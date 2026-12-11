// SPDX-License-Identifier: AGPL-3.0-only
//! The one way to a bus (ADR 0008 section 2.7, "The bus"): one fresh connection
//! per operation, on a scoped worker under a deadline that also bounds the
//! handshake, over a non-blocking socket whose peer uid is checked before the
//! first byte. The peer check compares the uid alone through `nix`, never the
//! pid (`clippy.toml` bans `rustix` `socket_peercred` and
//! `zbus::Connection::peer_creds`); a client running as the overflow uid
//! refuses every peer ([`BusError::PeerUncheckable`]). The deadline shuts the
//! socket down and joins the scoped worker, so no value of an operation moves
//! to a detached thread. Later calls go to the unique name of the first reply;
//! an owner that leaves is [`BusError::OwnerLeft`]. Only the first call is
//! repeated, on the race answer ([`Bus::call_first`]). The connection and the
//! socket stay private: the [`CheckedBusStream`] carries the peer check, and
//! [`run_on_bus`] is its one consumer. Reasons: ADR 0008 section 2.10.2,
//! `crates/secret-bus/src/bus.rs`.

use std::cell::{Cell, OnceCell};
use std::ffi::OsStr;
use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::marker::PhantomData;
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use nix::sys::socket::{UnixCredentials, getsockopt, sockopt::PeerCredentials};
use rustix::fd::AsFd;
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use rustix::process::{Uid, geteuid};
use serde::Serialize;
use zbus::names::OwnedUniqueName;
use zbus::{Connection, DynamicType, Message, connection::Builder};

use self::first_call::FirstCallKind;
use crate::address::{AddressRefused, BusEnvironment, SocketTarget};
use crate::error::{BusError, failure_of_a_pinned_call};

pub(crate) mod first_call;

/// The bound of one D-Bus call (ADR 0008 section 2.7).
pub const CALL_BOUND: Duration = Duration::from_secs(2);

/// The bound of one port call, handshake included: five calls of [`CALL_BOUND`]
/// (ADR 0008 section 2.7). `create` makes eight calls
/// under it, the handshake, `ReadAlias`, `OpenSession`, the search of the name, the
/// opening search of the mark of the name, the `CreateItem` of the item, the one of
/// its witness and the closing search of the mark (spec section 3.15.5, Create and
/// The bus): the deadline stays, and a store too slow for it is temporary. An
/// absence proof over
/// many collections can need more calls; it stops here too, as temporary. A race
/// answer adds at most two sends and 100 ms under it ([`Bus::call_first`]).
pub const OPERATION_DEADLINE: Duration = Duration::from_secs(10);

/// Where the kernel publishes the uid that an unmapped uid reads as in another
/// user namespace (`kernel.overflowuid`, default 65534).
const OVERFLOW_UID_FILE: &str = "/proc/sys/kernel/overflowuid";

/// The most bytes the overflow uid file may hold: ten digits of a `u32`, leading
/// zeros and the newline fit; anything longer is refused unread (ADR 0008 section 2.7).
const OVERFLOW_UID_FILE_CAP: usize = 16;

/// The service of the Secret Service API on the bus.
const SECRET_SERVICE_NAME: &str = "org.freedesktop.secrets";

/// The object path of the Service (Secret Service API 0.2).
pub const SERVICE_PATH: &str = "/org/freedesktop/secrets";

/// The interface of the Service object.
pub const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";

/// The object path that means "no object": no alias, no prompt needed.
pub const NO_OBJECT: &str = "/";

/// A socket whose peer was checked before any byte: the peer runs under the
/// effective uid of this process, which is not the kernel overflow uid. Minted
/// only by [`open_checked_stream`] and spent by [`run_on_bus`]; it lends no
/// descriptor and never turns back into a socket.
#[must_use = "a checked stream opens a bus only through run_on_bus"]
pub struct CheckedBusStream {
    stream: UnixStream,
}

impl std::fmt::Debug for CheckedBusStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CheckedBusStream")
            .finish_non_exhaustive()
    }
}

/// One operation's connection, made by the handshake of [`run_on_bus`] over a
/// [`CheckedBusStream`]; it exists only on the worker of that operation.
pub struct Bus {
    connection: Connection,
    service_owner: OwnerPin,
    /// Not `Send`: the answer of [`run_on_bus`] and its operation must be
    /// `Send`, so no `Bus` leaves the worker, as the answer or through a
    /// captured channel, past the deadline that shuts its socket.
    stays_on_the_worker: PhantomData<*const ()>,
}

/// The unique name every call after the first goes to: the sender of the first
/// reply, set once per operation by the bus daemon in the reply header (no call of
/// its own). Unset until the first reply that is not a first-call race answer of
/// `SearchItems` while a repeat is left; `None` once a first call failed otherwise
/// or its reply named no sender, and then no further call is sent.
#[derive(Default)]
struct OwnerPin {
    first_reply_sender: OnceCell<Option<OwnedUniqueName>>,
    /// The first call whose race answer pins nothing while a repeat is left.
    armed_for: Cell<Option<FirstCallKind>>,
}

impl OwnerPin {
    /// Where the next call goes: the well-known name before the first reply, the
    /// pinned owner after it.
    ///
    /// # Errors
    ///
    /// [`BusError::Unclassified`] once the first call failed or its reply named
    /// no sender: the owner cannot be pinned, so nothing more is sent.
    fn destination(&self) -> Result<&str, BusError> {
        match self.first_reply_sender.get() {
            None => Ok(SECRET_SERVICE_NAME),
            Some(Some(owner)) => Ok(owner.as_str()),
            Some(None) => Err(BusError::Unclassified),
        }
    }

    /// Whether the next call goes to a pinned owner.
    fn is_pinned(&self) -> bool {
        matches!(self.first_reply_sender.get(), Some(Some(_)))
    }

    /// Whether a first answer was taken: pinned, or refused for good.
    fn holds_a_first_answer(&self) -> bool {
        self.first_reply_sender.get().is_some()
    }

    /// Arms the pin for the next reply to a first call of `kind`, which has a repeat
    /// left.
    fn arm(&self, kind: FirstCallKind) {
        self.armed_for.set(Some(kind));
    }

    /// Clears the arm, whatever the reply was.
    fn disarm(&self) {
        self.armed_for.set(None);
    }

    /// Whether `reply` is the race error of an armed first `SearchItems`: it carries
    /// no sender (`zbus` 6.2.1 keeps none for `UnknownMethod`) and nothing of it is
    /// used, so it pins nothing and its repeat goes to the well-known name again.
    fn is_an_armed_race_error(&self, reply: &Result<Message, BusError>) -> bool {
        reply.is_err()
            && self
                .armed_for
                .get()
                .is_some_and(|kind| first_call::is_a_race_answer(kind.target(), reply))
    }

    /// Pins the sender of `reply` when it answers the first call; a later reply
    /// changes nothing, and neither does an armed race error
    /// ([`Self::is_an_armed_race_error`]).
    ///
    /// # Errors
    ///
    /// [`BusError::Unclassified`] when the first reply is a message without a
    /// sender: a reply the bus daemon did not stamp is not trusted.
    fn pin_on_the_first(&self, reply: &Result<Message, BusError>) -> Result<(), BusError> {
        if self.holds_a_first_answer() || self.is_an_armed_race_error(reply) {
            return Ok(());
        }
        let sender = reply
            .as_ref()
            .ok()
            .and_then(|message| message.header().sender().map(|name| name.to_owned().into()));
        let pinned = sender.is_some();
        // The cell was empty above and one operation runs its calls in sequence.
        drop(self.first_reply_sender.set(sender));
        if pinned || reply.is_err() {
            Ok(())
        } else {
            Err(BusError::Unclassified)
        }
    }
}

impl Bus {
    /// The handshake over the checked stream: the one connection of the
    /// workspace, one per stream, every call bounded by [`CALL_BOUND`].
    async fn establish(checked: CheckedBusStream) -> Result<Self, BusError> {
        let connection = Builder::unix_stream(checked.stream)
            .method_timeout(CALL_BOUND)
            .build()
            .await
            .map_err(|error| BusError::of_zbus_error(&error))?;
        Ok(Self {
            connection,
            service_owner: OwnerPin::default(),
            stays_on_the_worker: PhantomData,
        })
    }

    /// One method call on the Secret Service. The one send of the workspace:
    /// every call passes here, under [`CALL_BOUND`], and every call after the
    /// first goes to the owner that sent the first reply. Only the D-Bus error
    /// name of a failed reply is kept.
    ///
    /// # Errors
    ///
    /// [`BusError::Unclassified`] once the first call failed or its first reply
    /// named no sender, [`BusError::OwnerLeft`] when the pinned owner is gone,
    /// the failure of the call otherwise.
    pub async fn call<Body>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &Body,
    ) -> Result<Message, BusError>
    where
        Body: Serialize + DynamicType,
    {
        let destination = self.service_owner.destination()?;
        let to_the_pinned_owner = self.service_owner.is_pinned();
        #[cfg(feature = "test-support")]
        crate::call_seam::before(method);
        let reply = self
            .connection
            .call_method(Some(destination), path, Some(interface), method, body)
            .await
            .map_err(|error| BusError::of_zbus_error(&error));
        if to_the_pinned_owner {
            return reply.map_err(failure_of_a_pinned_call);
        }
        self.service_owner.pin_on_the_first(&reply)?;
        reply
    }
}

/// Runs `operation` on the one connection of `checked`, under
/// [`OPERATION_DEADLINE`]: the handshake and the operation run on a scoped
/// worker, which the deadline stops by shutting the socket down and joining it.
///
/// # Errors
///
/// [`BusError::Stalled`] when the deadline passes, [`BusError::Unclassified`]
/// when the OS refuses the worker thread or the bus client panics, each as
/// `Failure`; the failure of the handshake or of `operation` otherwise.
pub fn run_on_bus<Answer, Failure, Operation, Pending>(
    checked: CheckedBusStream,
    operation: Operation,
) -> Result<Answer, Failure>
where
    Answer: Send,
    Failure: From<BusError> + Send,
    Operation: FnOnce(Bus) -> Pending + Send,
    Pending: Future<Output = Result<Answer, Failure>>,
{
    let interrupt = checked
        .stream
        .try_clone()
        .map_err(|_| BusError::Unclassified)?;
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        // A thread the OS refuses (`RLIMIT_NPROC`, memory) is not a verdict on the store.
        let worker = thread::Builder::new()
            .spawn_scoped(scope, move || {
                let answer =
                    zbus::block_on(async move { operation(Bus::establish(checked).await?).await });
                // The receiver lives until the join below; a late answer is dropped with it.
                drop(sender.send(answer));
            })
            .map_err(|_| Failure::from(BusError::Unclassified))?;
        let outcome = receiver.recv_timeout(OPERATION_DEADLINE);
        // A failed shutdown means the socket is already closed: the worker has ended.
        drop(interrupt.shutdown(Shutdown::Both));
        let joined = worker.join();
        match (outcome, joined) {
            (Ok(answer), Ok(())) => answer,
            (Err(mpsc::RecvTimeoutError::Timeout), _) => Err(BusError::Stalled.into()),
            // A panic inside the bus client is not a verdict on the store.
            _ => Err(BusError::Unclassified.into()),
        }
    })
}

/// The first socket of `environment` that accepts and whose peer is this user,
/// as the one stream [`run_on_bus`] takes. The effective uid and the overflow uid
/// are read here, before any socket, and never taken as arguments.
///
/// # Errors
///
/// [`BusError::PeerUncheckable`] when the overflow uid file cannot be read or
/// this client runs as the overflow uid, [`BusError::NoBus`] when the address is
/// refused or no socket qualifies, the last other failure of a socket otherwise.
pub fn open_checked_stream(environment: &BusEnvironment) -> Result<CheckedBusStream, BusError> {
    let effective_uid = geteuid();
    // Read once per operation and before any socket: a failed read is a verdict
    // for this operation only, never cached (ADR 0008 section 2.7).
    let overflow_uid = read_overflow_uid()?;
    let targets = environment
        .targets(effective_uid.as_raw())
        .map_err(|AddressRefused| BusError::NoBus)?;
    let mut last_failure = BusError::NoBus;
    for target in &targets {
        match open_one(target, effective_uid, overflow_uid) {
            Ok(stream) => return Ok(stream),
            Err(BusError::NoBus) => {}
            Err(failure) => last_failure = failure,
        }
    }
    Err(last_failure)
}

/// Connects without blocking and checks the peer before any byte is written: the
/// one mint of a [`CheckedBusStream`].
fn open_one(
    target: &SocketTarget,
    effective_uid: Uid,
    overflow_uid: u32,
) -> Result<CheckedBusStream, BusError> {
    let address = match target {
        SocketTarget::Path(path) => SocketAddrUnix::new(OsStr::from_bytes(path)),
        SocketTarget::Abstract(name) => SocketAddrUnix::new_abstract_name(name),
    }
    .map_err(|_| BusError::NoBus)?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC),
        None,
    )
    .map_err(|_| BusError::Unclassified)?;
    connect(&socket, &address).map_err(failure_of_connect)?;
    check_the_peer_is_this_user(peer_credentials_of(&socket)?, effective_uid, overflow_uid)?;
    Ok(CheckedBusStream {
        stream: UnixStream::from(socket),
    })
}

/// The credentials the kernel recorded for the peer of `socket` (`SO_PEERCRED`).
///
/// # Errors
///
/// [`BusError::Unclassified`] when the kernel refuses the read: no verdict on
/// the store.
fn peer_credentials_of(socket: &impl AsFd) -> Result<UnixCredentials, BusError> {
    getsockopt(socket, PeerCredentials).map_err(|_| BusError::Unclassified)
}

/// The overflow uid of this kernel (`kernel.overflowuid`).
///
/// # Errors
///
/// [`BusError::PeerUncheckable`] when the file cannot be read or is not a
/// canonical decimal `u32` ([`parse_overflow_uid`]).
fn read_overflow_uid() -> Result<u32, BusError> {
    let file = File::open(OVERFLOW_UID_FILE).map_err(|_| BusError::PeerUncheckable)?;
    parse_overflow_uid(file)
}

/// The overflow uid in `source`: one or more ASCII digits and at most one
/// trailing newline, a `u32` (leading zeros are the same value, nothing is hashed
/// or signed). Reads at most [`OVERFLOW_UID_FILE_CAP`] bytes plus one, so a long
/// source costs a bounded read.
///
/// # Errors
///
/// [`BusError::PeerUncheckable`] for a read error, a source longer than the
/// cap, an empty one, any byte that is not a digit (`u32::from_str` would take a
/// leading plus), or a value above `u32::MAX`.
fn parse_overflow_uid(source: impl Read) -> Result<u32, BusError> {
    let mut text = Vec::with_capacity(OVERFLOW_UID_FILE_CAP + 1);
    source
        .take(OVERFLOW_UID_FILE_CAP as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| BusError::PeerUncheckable)?;
    if text.len() > OVERFLOW_UID_FILE_CAP {
        return Err(BusError::PeerUncheckable);
    }
    let digits = text.strip_suffix(b"\n").unwrap_or(&text);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(BusError::PeerUncheckable);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(BusError::PeerUncheckable)
}

/// Accepts a peer of this user, whatever its pid (ADR 0008 section 2.7): a peer in
/// another pid namespace has pid 0 and the same uid.
/// A client that runs as `overflow_uid` accepts no peer: an unmapped peer of a
/// foreign user namespace reads as that uid too.
///
/// # Errors
///
/// [`BusError::PeerUncheckable`] when `effective_uid` is `overflow_uid`, before
/// the uid is compared; [`BusError::NoBus`] when the peer runs under another
/// uid: the address was taken over by another local user, and that user gets no
/// byte.
fn check_the_peer_is_this_user(
    peer: UnixCredentials,
    effective_uid: Uid,
    overflow_uid: u32,
) -> Result<(), BusError> {
    if effective_uid.as_raw() == overflow_uid {
        return Err(BusError::PeerUncheckable);
    }
    if peer.uid() == effective_uid.as_raw() {
        Ok(())
    } else {
        Err(BusError::NoBus)
    }
}

fn failure_of_connect(errno: Errno) -> BusError {
    match errno {
        Errno::NOENT | Errno::CONNREFUSED => BusError::NoBus,
        // The backlog of the listener is full; never wait for it.
        Errno::AGAIN | Errno::INPROGRESS => BusError::Stalled,
        _ => BusError::Unclassified,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn a_connect_error_maps_to_its_row_of_the_table() {
        assert_eq!(failure_of_connect(Errno::NOENT), BusError::NoBus);
        assert_eq!(failure_of_connect(Errno::CONNREFUSED), BusError::NoBus);
        assert_eq!(failure_of_connect(Errno::AGAIN), BusError::Stalled);
        assert_eq!(failure_of_connect(Errno::ACCESS), BusError::Unclassified);
    }

    /// A credential as the kernel writes it, through the `ucred` the nix type wraps.
    fn a_peer(pid: i32, uid: u32) -> UnixCredentials {
        UnixCredentials::from(nix::libc::ucred { pid, uid, gid: 0 })
    }

    const A_VISIBLE_PID: i32 = 4242;

    /// An overflow uid that is not `uid`, so a test of a client that runs as `uid`
    /// never meets the overflow refusal.
    fn an_overflow_uid_other_than(uid: Uid) -> u32 {
        uid.as_raw().wrapping_add(1)
    }
    /// The kernel overflow uid (`/proc/sys/kernel/overflowuid`, default 65534):
    /// what an unmapped uid of another user namespace reads as.
    const OVERFLOW_UID: u32 = 65_534;

    #[test]
    fn a_peer_of_this_user_in_another_pid_namespace_is_accepted() {
        let this_user = geteuid();

        assert_eq!(
            check_the_peer_is_this_user(
                a_peer(0, this_user.as_raw()),
                this_user,
                an_overflow_uid_other_than(this_user)
            ),
            Ok(())
        );
    }

    #[test]
    fn a_peer_of_this_user_with_a_visible_pid_is_accepted() {
        let this_user = geteuid();

        assert_eq!(
            check_the_peer_is_this_user(
                a_peer(A_VISIBLE_PID, this_user.as_raw()),
                this_user,
                an_overflow_uid_other_than(this_user)
            ),
            Ok(())
        );
    }

    #[test]
    fn a_peer_of_another_uid_is_no_bus_whatever_its_pid() {
        let this_user = Uid::from_raw(1000);

        for pid in [0, A_VISIBLE_PID] {
            assert_eq!(
                check_the_peer_is_this_user(a_peer(pid, 1001), this_user, OVERFLOW_UID),
                Err(BusError::NoBus)
            );
            assert_eq!(
                check_the_peer_is_this_user(a_peer(pid, 0), this_user, OVERFLOW_UID),
                Err(BusError::NoBus)
            );
        }
    }

    /// A peer that reads as the overflow uid is compared like any other uid for a
    /// client of another uid; the client that runs as the overflow uid itself is
    /// the case of the tests below (ADR 0008 section 2.7).
    #[test]
    fn a_peer_of_the_overflow_uid_is_no_bus_for_another_user() {
        assert_eq!(
            check_the_peer_is_this_user(a_peer(0, OVERFLOW_UID), Uid::from_raw(1000), OVERFLOW_UID),
            Err(BusError::NoBus)
        );
    }

    #[test]
    fn a_client_running_as_the_overflow_uid_refuses_a_peer_of_its_own_uid() {
        let overflow_client = Uid::from_raw(OVERFLOW_UID);

        for pid in [0, A_VISIBLE_PID] {
            assert_eq!(
                check_the_peer_is_this_user(
                    a_peer(pid, OVERFLOW_UID),
                    overflow_client,
                    OVERFLOW_UID
                ),
                Err(BusError::PeerUncheckable)
            );
        }
    }

    #[test]
    fn a_client_that_is_not_the_overflow_uid_accepts_its_own_uid() {
        assert_eq!(
            check_the_peer_is_this_user(a_peer(0, 1000), Uid::from_raw(1000), OVERFLOW_UID),
            Ok(())
        );
    }

    #[test]
    fn the_refusal_follows_the_overflow_uid_the_kernel_reports() {
        let client = Uid::from_raw(70_000);
        assert_eq!(
            check_the_peer_is_this_user(a_peer(0, 70_000), client, 70_000),
            Err(BusError::PeerUncheckable)
        );
        let default_overflow_client = Uid::from_raw(OVERFLOW_UID);
        assert_eq!(
            check_the_peer_is_this_user(a_peer(0, OVERFLOW_UID), default_overflow_client, 70_000),
            Ok(())
        );
    }

    #[test]
    fn a_canonical_overflow_uid_file_is_read() {
        let padded = format!("{:0>15}\n", 65_534);
        for (text, value) in [
            ("65534\n", 65_534),
            ("65534", 65_534),
            ("0\n", 0),
            ("4294967295\n", u32::MAX),
            (padded.as_str(), 65_534),
        ] {
            assert_eq!(parse_overflow_uid(Cursor::new(text)), Ok(value), "{text:?}");
        }
    }

    /// A reader that always fails, as a procfs file that cannot be read does.
    struct UnreadableFile;

    impl Read for UnreadableFile {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    }

    #[test]
    fn a_file_that_is_not_one_canonical_decimal_refuses_the_bus() {
        let too_long = format!("{:0>16}\n", 65_534);
        let huge = "9".repeat(1 << 20);
        for text in [
            "",
            "\n",
            "+65534\n",
            " 65534\n",
            "65534 \n",
            "65534\n\n",
            "6553a\n",
            "4294967296\n",
            too_long.as_str(),
            huge.as_str(),
        ] {
            assert_eq!(
                parse_overflow_uid(Cursor::new(text)),
                Err(BusError::PeerUncheckable),
                "{:?}",
                &text[..text.len().min(20)]
            );
        }
        assert_eq!(
            parse_overflow_uid(UnreadableFile),
            Err(BusError::PeerUncheckable)
        );
    }

    #[test]
    fn the_kernel_overflow_uid_file_of_this_host_is_read() {
        assert!(read_overflow_uid().is_ok());
    }

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process_of_this_user() {
        let (near, _far) = UnixStream::pair().expect("a socket pair");

        let peer = peer_credentials_of(&near).expect("the kernel records the peer");

        assert_eq!(peer.uid(), geteuid().as_raw());
        // The only read of a pid in this file: the real kernel value, to show the
        // credential is the peer's, not a default.
        assert_eq!(
            u32::try_from(peer.pid()).expect("a visible pid"),
            std::process::id()
        );
        let overflow_uid = read_overflow_uid().expect("the kernel reports its overflow uid");
        assert_eq!(
            check_the_peer_is_this_user(peer, geteuid(), overflow_uid),
            Ok(())
        );
    }

    #[test]
    fn the_deadline_is_five_call_bounds() {
        assert_eq!(CALL_BOUND, Duration::from_secs(2));
        assert_eq!(OPERATION_DEADLINE, CALL_BOUND * 5);
    }

    fn a_reply_from(sender: Option<&str>) -> Message {
        let call = Message::method_call("/", "Probe")
            .destination(SECRET_SERVICE_NAME)
            .build(&())
            .expect("a valid message");
        let reply = Message::method_return(&call.header());
        let reply = match sender {
            Some(name) => reply.sender(name),
            None => reply,
        };
        reply.build(&()).expect("a valid reply")
    }

    #[test]
    fn the_first_reply_pins_every_later_call_to_its_sender() {
        let pin = OwnerPin::default();
        assert_eq!(pin.destination(), Ok(SECRET_SERVICE_NAME));

        assert_eq!(
            pin.pin_on_the_first(&Ok(a_reply_from(Some(":1.7")))),
            Ok(())
        );
        // The gate of `Bus::call_first`: a later first call repeats nothing.
        assert!(pin.holds_a_first_answer());
        assert_eq!(
            pin.pin_on_the_first(&Ok(a_reply_from(Some(":1.9")))),
            Ok(())
        );
        assert_eq!(pin.pin_on_the_first(&Err(BusError::Stalled)), Ok(()));

        assert_eq!(pin.destination(), Ok(":1.7"));
    }

    #[test]
    fn a_first_reply_without_a_sender_refuses_the_operation() {
        let pin = OwnerPin::default();

        assert_eq!(
            pin.pin_on_the_first(&Ok(a_reply_from(None))),
            Err(BusError::Unclassified)
        );
        assert_eq!(pin.destination(), Err(BusError::Unclassified));
    }

    #[test]
    fn only_a_set_pin_counts_as_pinned() {
        let pin = OwnerPin::default();
        assert!(!pin.is_pinned());
        assert_eq!(
            pin.pin_on_the_first(&Ok(a_reply_from(Some(":1.7")))),
            Ok(())
        );
        assert!(pin.is_pinned());

        let failed = OwnerPin::default();
        assert_eq!(failed.pin_on_the_first(&Err(BusError::Stalled)), Ok(()));
        assert!(!failed.is_pinned());
    }

    #[test]
    fn a_failed_first_call_sends_no_further_call() {
        let pin = OwnerPin::default();

        assert_eq!(pin.pin_on_the_first(&Err(BusError::Stalled)), Ok(()));
        // A refused first answer is held too, so no later first call repeats.
        assert!(pin.holds_a_first_answer());
        assert_eq!(pin.destination(), Err(BusError::Unclassified));
    }

    const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

    /// An error reply named `name` from a unique name, through the conversion the
    /// `zbus` socket reader applies to every error reply.
    fn an_error_reply(name: &str) -> Result<Message, BusError> {
        let call = Message::method_call("/", "Probe")
            .destination(SECRET_SERVICE_NAME)
            .build(&())
            .expect("a valid message");
        let reply = Message::error(&call.header(), name)
            .sender(":1.7")
            .build(&("detail",))
            .expect("a valid reply");
        Err(BusError::of_zbus_error(&zbus::Error::from(reply)))
    }

    #[test]
    fn a_first_race_error_leaves_the_pin_unset() {
        let pin = OwnerPin::default();

        pin.arm(FirstCallKind::ServiceSearch);
        assert_eq!(
            pin.pin_on_the_first(&an_error_reply(UNKNOWN_METHOD)),
            Ok(())
        );
        pin.disarm();

        assert!(!pin.holds_a_first_answer());
        assert!(!pin.is_pinned());
        assert_eq!(pin.destination(), Ok(SECRET_SERVICE_NAME));
        assert_eq!(
            pin.pin_on_the_first(&Ok(a_reply_from(Some(":1.42")))),
            Ok(())
        );
        assert_eq!(pin.destination(), Ok(":1.42"));
    }

    /// The real sequence of an exhausted `SearchItems`: the armed attempt leaves the
    /// pin unset, the disarm clears the arm, and the race error of the unarmed last
    /// attempt refuses the operation.
    #[test]
    fn the_race_error_of_the_last_attempt_after_a_disarm_refuses_the_operation() {
        let pin = OwnerPin::default();

        pin.arm(FirstCallKind::ServiceSearch);
        assert_eq!(
            pin.pin_on_the_first(&an_error_reply(UNKNOWN_METHOD)),
            Ok(())
        );
        pin.disarm();
        assert_eq!(pin.destination(), Ok(SECRET_SERVICE_NAME));

        assert_eq!(
            pin.pin_on_the_first(&an_error_reply(UNKNOWN_METHOD)),
            Ok(())
        );

        assert_eq!(pin.destination(), Err(BusError::Unclassified));
    }

    /// The `/` race reply of an armed `ReadAlias` is a method return: it pins its
    /// sender, so the repeats go to that owner.
    #[test]
    fn an_armed_alias_reply_pins_its_sender() {
        let call = Message::method_call("/", "Probe")
            .destination(SECRET_SERVICE_NAME)
            .build(&())
            .expect("a valid message");
        let no_object = zbus::OwnedObjectPath::try_from("/").expect("a valid path");
        let race_reply = Message::method_return(&call.header())
            .sender(":1.7")
            .build(&no_object)
            .expect("a valid reply");
        let pin = OwnerPin::default();

        pin.arm(FirstCallKind::DefaultAlias);
        assert_eq!(pin.pin_on_the_first(&Ok(race_reply)), Ok(()));
        pin.disarm();

        assert_eq!(pin.destination(), Ok(":1.7"));
    }

    #[test]
    fn any_other_first_error_pins_nothing() {
        let rows = [
            (
                "IsLocked with a sender",
                Some(FirstCallKind::ServiceSearch),
                an_error_reply("org.freedesktop.Secret.Error.IsLocked"),
            ),
            (
                "ServiceUnknown",
                Some(FirstCallKind::ServiceSearch),
                an_error_reply("org.freedesktop.DBus.Error.ServiceUnknown"),
            ),
            (
                "Stalled",
                Some(FirstCallKind::ServiceSearch),
                Err(BusError::Stalled),
            ),
            (
                "Unclassified",
                Some(FirstCallKind::ServiceSearch),
                Err(BusError::Unclassified),
            ),
            (
                "UnknownMethod to an armed alias",
                Some(FirstCallKind::DefaultAlias),
                an_error_reply(UNKNOWN_METHOD),
            ),
            (
                "UnknownMethod with no repeat left",
                None,
                an_error_reply(UNKNOWN_METHOD),
            ),
        ];
        for (row, armed, reply) in rows {
            let pin = OwnerPin::default();
            if let Some(kind) = armed {
                pin.arm(kind);
            }

            assert_eq!(pin.pin_on_the_first(&reply), Ok(()), "{row}");
            pin.disarm();

            assert_eq!(pin.destination(), Err(BusError::Unclassified), "{row}");
        }
    }

    /// A listener of this process at a fresh path, and the environment that names it.
    fn a_listener_of_this_process() -> (
        tempfile::TempDir,
        std::os::unix::net::UnixListener,
        BusEnvironment,
    ) {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("bus");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("a listener");
        let mut address = std::ffi::OsString::from("unix:path=");
        address.push(&path);
        (directory, listener, BusEnvironment::at(Some(address), None))
    }

    #[test]
    fn the_checked_stream_is_non_blocking_closes_on_exec_and_shows_no_address() {
        let (_directory, _listener, environment) = a_listener_of_this_process();

        let checked = open_checked_stream(&environment).expect("a peer of this user");

        let descriptor_flags =
            rustix::io::fcntl_getfd(&checked.stream).expect("the descriptor flags");
        assert!(descriptor_flags.contains(rustix::io::FdFlags::CLOEXEC));
        // Nothing was accepted or written: a blocking socket would wait here.
        let mut byte = [0_u8; 1];
        let read = (&checked.stream).read(&mut byte);
        assert_eq!(
            read.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock)
        );
        assert_eq!(format!("{checked:?}"), "CheckedBusStream { .. }");
    }

    #[test]
    fn the_peer_credentials_are_the_ones_the_kernel_recorded_for_the_listener() {
        let (_directory, _listener, environment) = a_listener_of_this_process();
        let checked = open_checked_stream(&environment).expect("a peer of this user");

        let credentials = peer_credentials_of(&checked.stream).expect("the peer credentials");

        assert_eq!(credentials.uid(), geteuid().as_raw());
        assert_eq!(
            credentials.pid(),
            i32::try_from(std::process::id()).expect("a pid")
        );
    }

    #[test]
    fn the_overflow_uid_is_the_one_of_this_kernel() {
        let text = std::fs::read_to_string(OVERFLOW_UID_FILE).expect("the overflow uid file");

        let read = read_overflow_uid();

        assert_eq!(
            read,
            Ok(text.trim_end().parse::<u32>().expect("a decimal uid"))
        );
    }
}
