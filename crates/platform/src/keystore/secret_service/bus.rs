// SPDX-License-Identifier: AGPL-3.0-only
//! The one way this crate reaches a bus (ADR 0008 section 2.7, holder H8, H11,
//! H12, F1, F2, F3, F5): one fresh connection per port call, over a socket whose
//! peer uid was checked before the first byte, on a scoped worker under a
//! deadline that also bounds the handshake.
//!
//! - The socket is opened here and non-blocking, so a full backlog answers at once
//!   and the peer check runs before the bus sees anything: another local user
//!   who took over a stale address gets no byte (F1, F3).
//! - The peer check compares the uid alone and never reads the pid (card PS-982,
//!   ruling SL-ASK-PS023): the kernel reports pid 0 for a peer in another pid
//!   namespace (Flatpak, bubblewrap, a container), and the uid does not depend on
//!   it. The credentials are read through `nix`, whose `ucred` holds a plain
//!   `pid_t`; `rustix` 1.1.5 `socket_peercred` builds a non-zero `Pid` from that 0,
//!   which is undefined behaviour (rustix issue 1698), so `clippy.toml` bans it and
//!   `zbus::Connection::peer_creds`, which calls it.
//! - A client that runs as the kernel overflow uid (`/proc/sys/kernel/overflowuid`)
//!   refuses every peer (ADR 0008 section 2.7, ruling SL-ASK-PS023 F4): a peer in a
//!   foreign user namespace reads as the overflow uid, so for such a client a
//!   uid match proves nothing. The file is read once per port call, before any
//!   socket, at most 16 bytes, and a file that cannot be read or is not a
//!   decimal `u32` refuses the bus the same way ([`BusFailure::PeerUncheckable`]).
//! - `method_timeout` bounds a call, not the handshake (F2), so a stopped bus would
//!   hold `build` for ever. The caller waits on a channel with the deadline, then
//!   shuts the socket down through a duplicate, which ends the worker, and joins it.
//! - The worker is always a fresh thread, so `zbus::block_on` never runs inside a
//!   task of another runtime (F5). The T1 value is borrowed by the scope and never
//!   moves to a detached thread.
//! - Every call after the first goes to the unique name that sent the first reply,
//!   never to `org.freedesktop.secrets` again (card PS-966, ruling SL-ASK-PS966). The
//!   bus routes a well-known name per message, so another provider that takes the
//!   name inside one operation would answer half of it: a search in the old store
//!   and a `Delete` or a mark search in the new one. With the owner pinned, an owner
//!   that leaves mid-operation answers `ServiceUnknown` or `NameHasNoOwner`, which
//!   becomes `BusFailure::OwnerLeft`: temporary in every operation, `available`
//!   included (review SL-PS966 item 1).
//! - The first `ReadAlias("default")` or `Service.SearchItems` of an operation is
//!   sent again on the first-call race answer of `gnome-keyring` 42.1, at most twice,
//!   through [`Bus::call`] like every call ([`Bus::call_first`] in `bus/first_call.rs`;
//!   ADR 0008 section 2.7 Create). No other call is ever repeated.
//! - [`zbus::Connection`] stays private to this file and the operation it serves.
//!   `clippy.toml` bans the entry points everywhere else; the two reviewed sites
//!   below are listed in `tools/guards/keylint/suppression-sites.txt`.

use std::cell::{Cell, OnceCell};
use std::ffi::OsStr;
use std::fs::File;
use std::future::Future;
use std::io::Read;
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
use super::address::{AddressRefused, BusEnvironment, SocketTarget};
use super::classify::{BusFailure, failure_of_a_pinned_call};

mod first_call;

pub(super) use self::first_call::FirstCall;

/// The bound of one D-Bus call (ADR 0008 section 2.7, user decision 2026-11-04).
const CALL_BOUND: Duration = Duration::from_secs(2);

/// The bound of one port call, handshake included: five calls of [`CALL_BOUND`]
/// (ADR 0008 section 2.7, user decision 2026-11-04). `create` makes eight calls
/// under it, the handshake, `ReadAlias`, `OpenSession`, the search of the name, the
/// opening search of the mark of the name, the `CreateItem` of the item, the one of
/// its witness and the closing search of the mark (spec section 3.15.5, Create and
/// The bus): the deadline stays, and a store too slow for it is temporary. An
/// absence proof over
/// many collections can need more calls; it stops here too, as temporary. A race
/// answer adds at most two sends and 100 ms under it ([`Bus::call_first`]).
pub(super) const OPERATION_DEADLINE: Duration = Duration::from_secs(10);

/// Where the kernel publishes the uid that an unmapped uid reads as in another
/// user namespace (`kernel.overflowuid`, default 65534).
const OVERFLOW_UID_FILE: &str = "/proc/sys/kernel/overflowuid";

/// The most bytes the overflow uid file may hold: ten digits of a `u32`, leading
/// zeros and the newline fit; anything longer is refused unread (ADR 0008 section 2.7).
const OVERFLOW_UID_FILE_CAP: usize = 16;

/// The service of the Secret Service API on the bus.
const SECRET_SERVICE_NAME: &str = "org.freedesktop.secrets";

/// One operation's connection.
pub(super) struct Bus {
    connection: Connection,
    service_owner: OwnerPin,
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
    /// [`BusFailure::Unclassified`] once the first call failed or its reply named
    /// no sender: the owner cannot be pinned, so nothing more is sent.
    fn destination(&self) -> Result<&str, BusFailure> {
        match self.first_reply_sender.get() {
            None => Ok(SECRET_SERVICE_NAME),
            Some(Some(owner)) => Ok(owner.as_str()),
            Some(None) => Err(BusFailure::Unclassified),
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
    /// left (holder SL-HOLD-PS1173-r2 R4).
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
    fn is_an_armed_race_error(&self, reply: &Result<Message, BusFailure>) -> bool {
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
    /// [`BusFailure::Unclassified`] when the first reply is a message without a
    /// sender: a reply the bus daemon did not stamp is not trusted.
    fn pin_on_the_first(&self, reply: &Result<Message, BusFailure>) -> Result<(), BusFailure> {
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
            Err(BusFailure::Unclassified)
        }
    }
}

impl Bus {
    /// The handshake over the checked stream. The one connection site.
    async fn establish(stream: UnixStream) -> Result<Self, BusFailure> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one connection of the adapter, over the stream open_one checked \
                      (ADR 0008 section 2.7); the expect also proves the ban still fires"
        )]
        let builder = Builder::unix_stream(stream);
        let connection = builder
            .method_timeout(CALL_BOUND)
            .build()
            .await
            .map_err(|error| BusFailure::of_zbus_error(&error))?;
        Ok(Self {
            connection,
            service_owner: OwnerPin::default(),
        })
    }

    /// One method call on the Secret Service. The one call site: every call of
    /// the adapter passes here, under [`CALL_BOUND`], and every call after the
    /// first goes to the owner that sent the first reply ([`OwnerPin`]).
    pub(super) async fn call<Body>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &Body,
    ) -> Result<Message, BusFailure>
    where
        Body: Serialize + DynamicType,
    {
        let destination = self.service_owner.destination()?;
        let to_the_pinned_owner = self.service_owner.is_pinned();
        call_seam::before(method);
        #[expect(
            clippy::disallowed_methods,
            reason = "the one method call of the adapter (ADR 0008 section 2.7); the expect \
                      also proves the ban still fires"
        )]
        let reply =
            self.connection
                .call_method(Some(destination), path, Some(interface), method, body);
        let reply = reply
            .await
            .map_err(|error| BusFailure::of_zbus_error(&error));
        if to_the_pinned_owner {
            return reply.map_err(failure_of_a_pinned_call);
        }
        self.service_owner.pin_on_the_first(&reply)?;
        reply
    }
}

/// Where a daemon test acts on the store right before a call is sent, and where it
/// records which calls an operation sends (holder SL-HOLD-PS966 test T0, ruling
/// SL-ASK-PS966, review SL-PS966 item 2). Nothing in a product build.
#[cfg(not(test))]
mod call_seam {
    pub(super) const fn before(_method: &str) {}

    pub(super) const fn before_a_repeat(_method: &str) {}
}

/// The test form of the seam: records `method` and runs the pause a daemon test
/// planted for it. A repeat of a first call is recorded apart, so the recorded
/// calls stay the calls whose answers the operation used.
#[cfg(test)]
mod call_seam {
    pub(super) fn before(method: &str) {
        super::super::daemon_tests::call_seam::record_and_run_the_pause_before(method);
    }

    pub(super) fn before_a_repeat(method: &str) {
        super::super::daemon_tests::call_seam::record_a_repeat_and_run_its_pause(method);
    }
}

/// Runs `operation` on a fresh connection under [`OPERATION_DEADLINE`].
///
/// # Errors
///
/// [`BusFailure::NoBus`] when no socket qualifies, [`BusFailure::Stalled`] when
/// the deadline passes, [`BusFailure::PeerUncheckable`] when this client runs as the
/// kernel overflow uid or the overflow uid file cannot be read,
/// [`BusFailure::Unclassified`] when the OS refuses the worker thread, the failure
/// of `operation` otherwise.
pub(super) fn run_on_bus<Answer, Operation, Pending>(
    environment: &BusEnvironment,
    operation: Operation,
) -> Result<Answer, BusFailure>
where
    Answer: Send,
    Operation: FnOnce(Bus) -> Pending + Send,
    Pending: Future<Output = Result<Answer, BusFailure>>,
{
    let stream = open_checked_stream(environment)?;
    let interrupt = stream.try_clone().map_err(|_| BusFailure::Unclassified)?;
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        // A thread the OS refuses (`RLIMIT_NPROC`, memory) is not a verdict on the store.
        let worker = thread::Builder::new()
            .spawn_scoped(scope, move || {
                let answer =
                    zbus::block_on(async move { operation(Bus::establish(stream).await?).await });
                // The receiver lives until the join below; a late answer is dropped with it.
                drop(sender.send(answer));
            })
            .map_err(|_| BusFailure::Unclassified)?;
        let outcome = receiver.recv_timeout(OPERATION_DEADLINE);
        // A failed shutdown means the socket is already closed: the worker has ended.
        drop(interrupt.shutdown(Shutdown::Both));
        let joined = worker.join();
        match (outcome, joined) {
            (Ok(answer), Ok(())) => answer,
            (Err(mpsc::RecvTimeoutError::Timeout), _) => Err(BusFailure::Stalled),
            // A panic inside the bus client is not a verdict on the store.
            _ => Err(BusFailure::Unclassified),
        }
    })
}

/// The first socket of `environment` that accepts and whose peer is this user.
fn open_checked_stream(environment: &BusEnvironment) -> Result<UnixStream, BusFailure> {
    let effective_uid = geteuid();
    // Read once per operation and before any socket: a failed read is a verdict
    // for this operation only, never cached (ADR 0008 section 2.7).
    let overflow_uid = read_overflow_uid()?;
    let targets = environment
        .targets(effective_uid.as_raw())
        .map_err(|AddressRefused| BusFailure::NoBus)?;
    let mut last_failure = BusFailure::NoBus;
    for target in &targets {
        match open_one(target, effective_uid, overflow_uid) {
            Ok(stream) => return Ok(stream),
            Err(BusFailure::NoBus) => {}
            Err(failure) => last_failure = failure,
        }
    }
    Err(last_failure)
}

/// Connects without blocking and checks the peer before any byte is written.
fn open_one(
    target: &SocketTarget,
    effective_uid: Uid,
    overflow_uid: u32,
) -> Result<UnixStream, BusFailure> {
    let address = match target {
        SocketTarget::Path(path) => SocketAddrUnix::new(OsStr::from_bytes(path)),
        SocketTarget::Abstract(name) => SocketAddrUnix::new_abstract_name(name),
    }
    .map_err(|_| BusFailure::NoBus)?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| BusFailure::Unclassified)?;
    connect(&socket, &address).map_err(failure_of_connect)?;
    check_the_peer_is_this_user(peer_credentials_of(&socket)?, effective_uid, overflow_uid)?;
    Ok(UnixStream::from(socket))
}

/// The credentials the kernel recorded for the peer of `socket` (`SO_PEERCRED`).
///
/// # Errors
///
/// [`BusFailure::Unclassified`] when the kernel refuses the read: no verdict on
/// the store.
fn peer_credentials_of(socket: &impl AsFd) -> Result<UnixCredentials, BusFailure> {
    getsockopt(socket, PeerCredentials).map_err(|_| BusFailure::Unclassified)
}

/// The overflow uid of this kernel (`kernel.overflowuid`).
///
/// # Errors
///
/// [`BusFailure::PeerUncheckable`] when the file cannot be read or is not a
/// canonical decimal `u32` ([`parse_overflow_uid`]).
fn read_overflow_uid() -> Result<u32, BusFailure> {
    let file = File::open(OVERFLOW_UID_FILE).map_err(|_| BusFailure::PeerUncheckable)?;
    parse_overflow_uid(file)
}

/// The overflow uid in `source`: one or more ASCII digits and at most one
/// trailing newline, a `u32` (leading zeros are the same value, nothing is hashed
/// or signed). Reads at most [`OVERFLOW_UID_FILE_CAP`] bytes plus one, so a long
/// source costs a bounded read.
///
/// # Errors
///
/// [`BusFailure::PeerUncheckable`] for a read error, a source longer than the
/// cap, an empty one, any byte that is not a digit (`u32::from_str` would take a
/// leading plus), or a value above `u32::MAX`.
fn parse_overflow_uid(source: impl Read) -> Result<u32, BusFailure> {
    let mut text = Vec::with_capacity(OVERFLOW_UID_FILE_CAP + 1);
    source
        .take(OVERFLOW_UID_FILE_CAP as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| BusFailure::PeerUncheckable)?;
    if text.len() > OVERFLOW_UID_FILE_CAP {
        return Err(BusFailure::PeerUncheckable);
    }
    let digits = text.strip_suffix(b"\n").unwrap_or(&text);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(BusFailure::PeerUncheckable);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(BusFailure::PeerUncheckable)
}

/// Accepts a peer of this user, whatever its pid (ADR 0008 section 2.7, ruling
/// SL-ASK-PS023): a peer in another pid namespace has pid 0 and the same uid.
/// A client that runs as `overflow_uid` accepts no peer: an unmapped peer of a
/// foreign user namespace reads as that uid too (ruling SL-ASK-PS023 F4).
///
/// # Errors
///
/// [`BusFailure::PeerUncheckable`] when `effective_uid` is `overflow_uid`, before
/// the uid is compared; [`BusFailure::NoBus`] when the peer runs under another
/// uid: the address was taken over by another local user, and that user gets no
/// byte.
fn check_the_peer_is_this_user(
    peer: UnixCredentials,
    effective_uid: Uid,
    overflow_uid: u32,
) -> Result<(), BusFailure> {
    if effective_uid.as_raw() == overflow_uid {
        return Err(BusFailure::PeerUncheckable);
    }
    if peer.uid() == effective_uid.as_raw() {
        Ok(())
    } else {
        Err(BusFailure::NoBus)
    }
}

fn failure_of_connect(errno: Errno) -> BusFailure {
    match errno {
        Errno::NOENT | Errno::CONNREFUSED => BusFailure::NoBus,
        // The backlog of the listener is full; never wait for it.
        Errno::AGAIN | Errno::INPROGRESS => BusFailure::Stalled,
        _ => BusFailure::Unclassified,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::super::store_mark::STORE_MARK_CAP;
    use super::*;

    #[test]
    fn a_connect_error_maps_to_its_row_of_the_table() {
        assert_eq!(failure_of_connect(Errno::NOENT), BusFailure::NoBus);
        assert_eq!(failure_of_connect(Errno::CONNREFUSED), BusFailure::NoBus);
        assert_eq!(failure_of_connect(Errno::AGAIN), BusFailure::Stalled);
        assert_eq!(failure_of_connect(Errno::ACCESS), BusFailure::Unclassified);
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
                Err(BusFailure::NoBus)
            );
            assert_eq!(
                check_the_peer_is_this_user(a_peer(pid, 0), this_user, OVERFLOW_UID),
                Err(BusFailure::NoBus)
            );
        }
    }

    /// A peer that reads as the overflow uid is compared like any other uid for a
    /// client of another uid; the client that runs as the overflow uid itself is
    /// the case of the tests below (ADR 0008 section 2.7, ruling SL-ASK-PS023 F4).
    #[test]
    fn a_peer_of_the_overflow_uid_is_no_bus_for_another_user() {
        assert_eq!(
            check_the_peer_is_this_user(a_peer(0, OVERFLOW_UID), Uid::from_raw(1000), OVERFLOW_UID),
            Err(BusFailure::NoBus)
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
                Err(BusFailure::PeerUncheckable)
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
            Err(BusFailure::PeerUncheckable)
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
                Err(BusFailure::PeerUncheckable),
                "{:?}",
                &text[..text.len().min(20)]
            );
        }
        assert_eq!(
            parse_overflow_uid(UnreadableFile),
            Err(BusFailure::PeerUncheckable)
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

    /// Ruling SL-ASK-PS966 (a): `prepare` reads at most every mark after the
    /// handshake and the mark search, so the cap cannot drift from the deadline.
    #[test]
    fn the_mark_cap_fills_the_deadline_after_the_handshake_and_the_mark_search() {
        let calls_of_prepare = u32::try_from(STORE_MARK_CAP + 2).expect("a small cap");
        assert_eq!(CALL_BOUND * calls_of_prepare, OPERATION_DEADLINE);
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
        assert_eq!(pin.pin_on_the_first(&Err(BusFailure::Stalled)), Ok(()));

        assert_eq!(pin.destination(), Ok(":1.7"));
    }

    #[test]
    fn a_first_reply_without_a_sender_refuses_the_operation() {
        let pin = OwnerPin::default();

        assert_eq!(
            pin.pin_on_the_first(&Ok(a_reply_from(None))),
            Err(BusFailure::Unclassified)
        );
        assert_eq!(pin.destination(), Err(BusFailure::Unclassified));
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
        assert_eq!(failed.pin_on_the_first(&Err(BusFailure::Stalled)), Ok(()));
        assert!(!failed.is_pinned());
    }

    #[test]
    fn a_failed_first_call_sends_no_further_call() {
        let pin = OwnerPin::default();

        assert_eq!(pin.pin_on_the_first(&Err(BusFailure::Stalled)), Ok(()));
        // A refused first answer is held too, so no later first call repeats.
        assert!(pin.holds_a_first_answer());
        assert_eq!(pin.destination(), Err(BusFailure::Unclassified));
    }

    const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

    /// An error reply named `name` from a unique name, through the conversion the
    /// `zbus` socket reader applies to every error reply.
    fn an_error_reply(name: &str) -> Result<Message, BusFailure> {
        let call = Message::method_call("/", "Probe")
            .destination(SECRET_SERVICE_NAME)
            .build(&())
            .expect("a valid message");
        let reply = Message::error(&call.header(), name)
            .sender(":1.7")
            .build(&("detail",))
            .expect("a valid reply");
        Err(BusFailure::of_zbus_error(&zbus::Error::from(reply)))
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
    /// attempt refuses the operation (holder SL-HOLD-PS1173-r2 R4).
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

        assert_eq!(pin.destination(), Err(BusFailure::Unclassified));
    }

    /// The `/` race reply of an armed `ReadAlias` is a method return: it pins its
    /// sender, so the repeats go to that owner (holder SL-HOLD-PS1173-r2 R4).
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
                Err(BusFailure::Stalled),
            ),
            (
                "Unclassified",
                Some(FirstCallKind::ServiceSearch),
                Err(BusFailure::Unclassified),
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

            assert_eq!(pin.destination(), Err(BusFailure::Unclassified), "{row}");
        }
    }
}
