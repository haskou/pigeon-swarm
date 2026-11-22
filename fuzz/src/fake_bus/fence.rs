// SPDX-License-Identifier: AGPL-3.0-only
//! The fence of [`super::FakeBus::finish`] and the strays of O10 (holder SL-HOLD-PS958-r3, note 2/4):
//! the bus accepts connections one at a time in the order they came, so once it answered a fence
//! connection opened after the port call returned, every stray opened before is counted. The fence
//! also waits until the bus closed its side of the fence: the answer alone reaches the harness while
//! the bus still holds that descriptor, and a count of the descriptors of the process taken then is one
//! too many.

use std::io::Read;
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use super::{Shared, send_all};
use crate::breach::harness_fault;
use crate::environment::bus_name_of_this_process;
use crate::signals::connect_past_signals;

/// What the fence connection of [`FakeBus::finish`] sends first. A `zbus` client sends a NUL byte
/// first (`connection/handshake/common.rs`, `write_commands`), so no client of the adapter starts so.
const FENCE_GREETING: &[u8] = b"pigeon-fuzz-fence\r\n";

/// The byte the bus answers the fence with.
const FENCE_ANSWER: u8 = b'!';

/// How long the bus reads a connection with no plan before it counts it as a stray.
const STRAY_READ_TIMEOUT: Duration = Duration::from_secs(1);

/// Whether a connection with no plan is the fence of [`FakeBus::finish`]: its first bytes are
/// [`FENCE_GREETING`]. Anything else (a NUL byte, an end of stream, silence) is a stray.
fn is_the_fence(mut stream: &UnixStream) -> bool {
    if stream.set_read_timeout(Some(STRAY_READ_TIMEOUT)).is_err() {
        return false;
    }
    let mut greeting = [0_u8; FENCE_GREETING.len()];
    stream.read_exact(&mut greeting).is_ok() && greeting == FENCE_GREETING
}

/// Opens the fence: a raw connection of the harness itself (no zbus), which the bus accepts after
/// every connection that came before it (the backlog is first in, first out), waits for its answer,
/// then waits until the bus closed its side of it ([`Shared::closed_fences`] moved), all within
/// `timeout`.
pub(super) fn fence(shared: &Shared, timeout: Duration) {
    let started = Instant::now();
    let closed_before = *shared.closed_fences();
    let answered = SocketAddr::from_abstract_name(bus_name_of_this_process())
        .and_then(|address| connect_past_signals(&address))
        .and_then(|stream| {
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            let mut writing = &stream;
            std::io::Write::write_all(&mut writing, FENCE_GREETING)?;
            let mut answer = [0_u8; 1];
            (&stream).read_exact(&mut answer)?;
            Ok(answer[0] == FENCE_ANSWER)
        });
    if !matches!(answered, Ok(true)) {
        harness_fault("the fake bus did not answer the fence within the finish timeout");
    }
    wait_until_the_bus_closed_the_fence(
        shared,
        closed_before,
        timeout.saturating_sub(started.elapsed()),
    );
}

/// Waits until [`Shared::closed_fences`] moved past `closed_before`: the bus closed the descriptor of
/// the fence (a condition, never a sleep).
fn wait_until_the_bus_closed_the_fence(shared: &Shared, closed_before: usize, left: Duration) {
    let (_closed, waited) = shared
        .fence_closed
        .wait_timeout_while(shared.closed_fences(), left, |closed| {
            *closed == closed_before
        })
        .unwrap_or_else(PoisonError::into_inner);
    if waited.timed_out() {
        harness_fault("the fake bus did not close the fence within the finish timeout");
    }
}

/// Opens a connection to the fake bus the way a `zbus` client starts (a NUL byte, then `AUTH`) and
/// drops it: the stray of a reconnect, for the cases of O10.
pub fn connect_a_stray_client() {
    let opened = SocketAddr::from_abstract_name(bus_name_of_this_process())
        .and_then(|address| connect_past_signals(&address));
    let Ok(stream) = opened else {
        harness_fault("a stray client cannot reach the fake bus");
    };
    // The connection alone is the stray; whether the bytes went out changes nothing.
    let _sent: bool = send_all(&stream, b"\0AUTH EXTERNAL 30\r\n");
}

/// A connection with no plan: the fence is answered, then closed, and only then counted as closed
/// (the harness counts the descriptors of the process once [`super::FakeBus::finish`] returned); any other
/// is a stray, counted and closed.
pub(super) fn close_unplanned(stream: UnixStream, shared: &Shared) {
    if is_the_fence(&stream) {
        answer(&stream);
        drop(stream);
        *shared.closed_fences() += 1;
        shared.fence_closed.notify_all();
        return;
    }
    *shared
        .unexpected_connections
        .lock()
        .unwrap_or_else(PoisonError::into_inner) += 1;
    drop(stream.shutdown(Shutdown::Both));
}

/// Answers the fence connection `stream`.
fn answer(stream: &UnixStream) {
    // An answer that does not go out leaves the fence waiting, a harness fault there.
    let _sent: bool = send_all(stream, &[FENCE_ANSWER]);
}
