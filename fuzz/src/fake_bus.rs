// SPDX-License-Identifier: AGPL-3.0-only
//! The fake bus: a listener on the abstract socket of this process that plays `dbus-daemon` and the
//! Secret Service for the adapter, one planned connection at a time.
//!
//! For each port call the harness plans one connection ([`Plan`]): the honest [`Script`] and, at most,
//! one injection. Step 0 replaces the answer to the SASL lines; step `k >= 1` replaces the reply to
//! the `k`-th client message of the connection (`Hello` is 1, the first Secret Service call 2). The
//! injected bytes get every [`frame::SERIAL_MARKER`] replaced by the serial of the call they answer,
//! then every later client frame is drained and recorded until the client closes, so a call sent after
//! an injected reply is still judged. The write side is shut down at the first call the injected bytes
//! do not answer (at once when they hold no whole frame), and no earlier: `zbus` sends no call once its
//! reader met the end of the stream, so an end right behind an answer would race with the next call.
//!
//! The bus runs on its own named thread (the known-panic hook never lets a panic of a named thread
//! unwind), writes with `MSG_NOSIGNAL` only (a client that closed early answers `EPIPE`, never a
//! signal), and bounds every read and write, so it cannot hold a run for ever. A call that a signal
//! interrupts is made again ([`crate::signals`]): a signal is neither an input nor a reply.
//!
//! Every connection that comes with no plan is a stray: the bus closes it and counts it, and the
//! harness judges the count of each exec (O10, a reconnect inside one operation). The bus accepts
//! connections one at a time, in the order they came, so after a port call [`FakeBus::finish`] opens
//! a fence connection of its own and waits until the bus answered it: every stray the adapter opened
//! before it returned is counted by then.
//!
//! The bus closes its side of a connection before it tells the harness about it: the planned
//! connection before its transcript is published, the fence before [`FakeBus::finish`] returns. So
//! once `finish` returned, no descriptor of the bus side of the exec is open, and a count of the
//! descriptors of the process taken then is settled (the descriptor tests of `tests/reply.rs`).

use std::io::Read;
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::breach::{Breach, harness_fault};
use crate::environment::bus_name_of_this_process;
use crate::frame::{self, FrameReader};
use crate::sasl::{self, SaslReading};
use crate::script::Script;
use crate::signals::read_past_signals;
use crate::transcript::{ClientCall, Exchange, Transcript, reply_to_call_in};

mod fence;
mod sending;

pub use fence::connect_a_stray_client;
use sending::{send_all, send_with_descriptors};

/// The name of the thread of the fake bus.
pub const BUS_THREAD_NAME: &str = "pigeon-fuzz-bus";

/// How long the bus waits on one read or write of a client: past the adapter's whole operation
/// deadline (10 s, ADR 0008 section 2.7), so only a client that is gone hits it.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(15);

/// How long [`FakeBus::finish`] waits for the connection to end after the port call returned. The
/// thread count of `tests/reply.rs` waits as long for the threads of an exec to end.
pub const FINISH_TIMEOUT: Duration = Duration::from_secs(15);

/// The most the bus reads of the SASL lines before it gives up on a client.
const MAX_SASL_LENGTH: usize = 4096;

/// The end of the SASL lines of a client.
const BEGIN_LINE: &[u8] = b"BEGIN\r\n";

/// The answer of `dbus-daemon` to `AUTH EXTERNAL`: a fixed server GUID of 32 hex digits.
const AUTH_OK: &[u8] = b"OK 0123456789abcdef0123456789abcdef\r\n";

/// The answer to `NEGOTIATE_UNIX_FD`.
const AGREE_UNIX_FD: &[u8] = b"AGREE_UNIX_FD\r\n";

/// How many descriptors the fake bus passes with injected bytes (input byte 0, bit 3).
pub const PASSED_DESCRIPTORS: usize = 2;

/// The injection of one connection.
#[derive(Debug, Clone)]
pub struct Injection {
    /// 0: the SASL answer; `k >= 1`: the reply to client message `k`.
    pub step: u8,
    /// The bytes, with [`frame::SERIAL_MARKER`] where the reply serial goes.
    pub bytes: Vec<u8>,
    /// Whether the bytes go out with [`PASSED_DESCRIPTORS`] descriptors by `SCM_RIGHTS`.
    pub pass_descriptors: bool,
}

/// What the next connection gets.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The honest answers.
    pub script: Script,
    /// The injection, if any.
    pub injection: Option<Injection>,
}

enum Slot {
    Empty,
    Planned(Box<Plan>),
    Serving,
    Done(Box<Transcript>),
}

struct Shared {
    slot: Mutex<Slot>,
    changed: Condvar,
    unexpected_connections: Mutex<usize>,
    /// How many fence connections the bus answered and closed; it moves only after the descriptor of
    /// the fence is closed.
    closed_fences: Mutex<usize>,
    /// Signalled each time [`Self::closed_fences`] moves.
    fence_closed: Condvar,
}

impl Shared {
    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closed_fences(&self) -> MutexGuard<'_, usize> {
        self.closed_fences
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The fake bus of this process.
pub struct FakeBus {
    shared: Arc<Shared>,
}

/// The one fake bus of this process, started on first use: the abstract name is per process, so it can
/// be bound once.
#[must_use]
pub fn the_bus() -> &'static FakeBus {
    static BUS: OnceLock<FakeBus> = OnceLock::new();
    BUS.get_or_init(FakeBus::start)
}

impl FakeBus {
    fn start() -> Self {
        let name = bus_name_of_this_process();
        let Ok(address) = SocketAddr::from_abstract_name(&name) else {
            harness_fault("the abstract name of the fake bus is refused");
        };
        let Ok(listener) = UnixListener::bind_addr(&address) else {
            harness_fault("the fake bus cannot listen on its abstract name");
        };
        let shared = Arc::new(Shared {
            slot: Mutex::new(Slot::Empty),
            changed: Condvar::new(),
            unexpected_connections: Mutex::new(0),
            closed_fences: Mutex::new(0),
            fence_closed: Condvar::new(),
        });
        let serving = Arc::clone(&shared);
        let started = thread::Builder::new()
            .name(BUS_THREAD_NAME.to_owned())
            .spawn(move || accept_for_ever(&listener, &serving));
        if started.is_err() {
            harness_fault("the thread of the fake bus cannot start");
        }
        Self { shared }
    }

    /// Plans the next connection. A plan still pending from an earlier call is replaced.
    pub fn expect(&self, plan: Plan) {
        *self.shared.slot() = Slot::Planned(Box::new(plan));
    }

    /// After the port call returned: the transcript of the planned connection, `None` when the
    /// adapter never connected (the plan is withdrawn). Returns only once the fence connection was
    /// answered, so every stray opened before the port call returned is in
    /// [`Self::unexpected_connections`], and only once the bus closed the fence, so no descriptor of
    /// the bus side of the exec is still open.
    ///
    /// # Errors
    ///
    /// A MEDIUM [`Breach`] when the connection is still served [`FINISH_TIMEOUT`] after the port call
    /// returned: the adapter left a connection open past its own deadline.
    ///
    /// # Panics
    ///
    /// A harness fault when the bus does not answer and close the fence within [`FINISH_TIMEOUT`].
    pub fn finish(&self) -> Result<Option<Transcript>, Breach> {
        let transcript = self.planned_transcript()?;
        fence::fence(&self.shared, FINISH_TIMEOUT);
        Ok(transcript)
    }

    fn planned_transcript(&self) -> Result<Option<Transcript>, Breach> {
        let started = Instant::now();
        let mut slot = self.shared.slot();
        loop {
            match std::mem::replace(&mut *slot, Slot::Empty) {
                Slot::Empty | Slot::Planned(_) => return Ok(None),
                Slot::Done(transcript) => return Ok(Some(*transcript)),
                Slot::Serving => *slot = Slot::Serving,
            }
            let Some(left) = FINISH_TIMEOUT.checked_sub(started.elapsed()) else {
                return Err(Breach::medium(
                    "hang",
                    "the connection of the adapter is still open past the operation deadline",
                ));
            };
            slot = self
                .shared
                .changed
                .wait_timeout(slot, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// How many connections came with no plan (each was closed at once), the fences left out.
    #[must_use]
    pub fn unexpected_connections(&self) -> usize {
        *self
            .shared
            .unexpected_connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn accept_for_ever(listener: &UnixListener, shared: &Shared) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let plan = {
            let mut slot = shared.slot();
            match std::mem::replace(&mut *slot, Slot::Serving) {
                Slot::Planned(plan) => Some(plan),
                other => {
                    *slot = other;
                    None
                }
            }
        };
        let Some(plan) = plan else {
            fence::close_unplanned(stream, shared);
            continue;
        };
        let transcript = serve(&stream, &plan);
        drop(stream.shutdown(Shutdown::Both));
        // Closed before the transcript is published (module doc).
        drop(stream);
        *shared.slot() = Slot::Done(Box::new(transcript));
        shared.changed.notify_all();
    }
}

/// Serves one connection by `plan`.
fn serve(stream: &UnixStream, plan: &Plan) -> Transcript {
    let mut transcript = Transcript::default();
    if stream.set_read_timeout(Some(SOCKET_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(SOCKET_TIMEOUT)).is_err()
    {
        return transcript;
    }
    let Ok(mut reading) = stream.try_clone() else {
        return transcript;
    };
    let Some((lines, pending)) = read_sasl_lines(&mut reading) else {
        return transcript;
    };
    transcript.handshake_seen = true;
    let injection = plan.injection.as_ref();
    let mut frames = FrameReader::new(reading, pending);
    if let Some(injection) = injection.filter(|injection| injection.step == 0) {
        // zbus reads one SASL answer, and one more when it asked for descriptors; when it accepts
        // them, what follows is the start of its message stream ([`sasl`]).
        let asked_for_descriptors = contains(&lines, b"NEGOTIATE_UNIX_FD\r\n");
        inject(
            stream,
            injection,
            Injected::Sasl {
                asked_for_descriptors,
            },
            &mut transcript,
        );
    } else {
        let mut answer = AUTH_OK.to_vec();
        if contains(&lines, b"NEGOTIATE_UNIX_FD\r\n") {
            answer.extend_from_slice(AGREE_UNIX_FD);
        }
        if !send_all(stream, &answer) {
            return transcript;
        }
        transcript.handshake_answered = true;
    }
    serve_frames(stream, &mut frames, plan, injection, &mut transcript);
    transcript
}

fn serve_frames(
    stream: &UnixStream,
    frames: &mut FrameReader<UnixStream>,
    plan: &Plan,
    injection: Option<&Injection>,
    transcript: &mut Transcript,
) {
    let mut number = 0_usize;
    loop {
        let raw = match frames.next_frame() {
            Ok(Some(raw)) => raw,
            Ok(None) => return,
            Err(_) => {
                transcript.refused_client_bytes = true;
                return;
            }
        };
        number += 1;
        let call = ClientCall::decode(raw);
        if let Some(injection) = injection.filter(|injection| usize::from(injection.step) == number)
        {
            inject(stream, injection, Injected::Reply(&call), transcript);
        }
        if transcript.injected_at.is_some() {
            let reply = reply_to_call_in(&transcript.injected_frames, &call, number);
            if reply.is_none() {
                drop(stream.shutdown(Shutdown::Write));
            }
            transcript.exchanges.push(Exchange {
                call,
                reply,
                injected: true,
            });
            continue;
        }
        let reply = plan.script.reply_to(&call).ok();
        if let Some(reply) = &reply
            && !send_all(stream, reply.data())
        {
            return;
        }
        transcript.exchanges.push(Exchange {
            call,
            reply,
            injected: false,
        });
    }
}

/// Where the injected bytes go.
#[derive(Clone, Copy)]
enum Injected<'a> {
    /// In place of the SASL answers; `asked_for_descriptors`: the client sent `NEGOTIATE_UNIX_FD`.
    Sasl { asked_for_descriptors: bool },
    /// In place of the reply to the call.
    Reply(&'a ClientCall),
}

/// Sends the injection (after the serial rewrite when it answers a call). [`serve_frames`] ends the
/// stream at the first call it does not answer; bytes that hold no whole frame answer none, so the
/// stream ends right behind them. The frames recorded are the ones the client's reader takes: from the
/// start of its message stream, up to the first frame that does not parse, where the socket reader of
/// zbus stops (`connection/socket_reader.rs`). SASL answers zbus refuses start no message stream: no
/// frame is recorded, so none is paired with a call.
fn inject(
    stream: &UnixStream,
    injection: &Injection,
    place: Injected<'_>,
    transcript: &mut Transcript,
) {
    let mut bytes = injection.bytes.clone();
    let stream_start = match place {
        Injected::Reply(call) => {
            frame::rewrite_serial_marker(&mut bytes, call.serial);
            Some(0)
        }
        Injected::Sasl {
            asked_for_descriptors,
        } => match sasl::zbus_reading(&bytes, asked_for_descriptors) {
            SaslReading::Completes { stream_start } => Some(stream_start),
            SaslReading::Refused => None,
        },
    };
    transcript.injected_at = Some(injection.step);
    transcript.injected_frames = stream_start
        .and_then(|start| bytes.get(start..))
        .map(|stream| {
            frame::split_frames(stream)
                .into_iter()
                .map_while(Result::ok)
                .collect()
        })
        .unwrap_or_default();
    if injection.pass_descriptors {
        transcript.descriptors_passed = send_with_descriptors(stream, &bytes);
    } else {
        send_all(stream, &bytes);
    }
    if transcript.injected_frames.is_empty() {
        drop(stream.shutdown(Shutdown::Write));
    }
}

/// The SASL lines up to and with `BEGIN`, and the bytes the client sent after them; `None` when the
/// client ends, fails or sends more than [`MAX_SASL_LENGTH`] bytes first.
pub fn read_sasl_lines(stream: &mut impl Read) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut received = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        if let Some(end) = find(&received, BEGIN_LINE) {
            let rest = received.split_off(end + BEGIN_LINE.len());
            return Some((received, rest));
        }
        if received.len() > MAX_SASL_LENGTH {
            return None;
        }
        let read = read_past_signals(stream, &mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&chunk[..read]);
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}
