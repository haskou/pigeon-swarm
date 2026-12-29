// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of a Keychain operation (spec section 3.15.5, Bounds): 2 s per call and 10 s per
//! operation, the values of the Linux adapter (ADR 0008 section 2.7).
//!
//! A keychain call cannot be cancelled, so the calls of one operation run on one named worker
//! thread, which owns everything they read or write (the names and, for a create, its own
//! zeroizing copy of the value), and reports each finished call. The caller waits for the next
//! report up to the call bound and up to the deadline of the operation; past either the answer is
//! [`CallFailure::Bound`] (`Temporary(ServiceInterrupted)`) and the worker is left to finish,
//! detached. An answer that arrives after the caller left is dropped with the channel, so a value
//! in it is wiped by its own type. A worker the system refuses is [`CallFailure::NoWorker`].

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use super::classify::CallFailure;

/// The longest one keychain call may take.
pub(super) const CALL_BOUND: Duration = Duration::from_secs(2);
/// The longest one operation may take, every call included. The security chip
/// has the same bound (`keystore/security_chip/operations.rs`).
pub(in crate::keystore) const OPERATION_DEADLINE: Duration = Duration::from_secs(10);

/// The name of the worker thread, for the system's thread list.
const WORKER_NAME: &str = "pigeon-keychain";

/// The two bounds of an operation. The product uses [`Bounds::OF_THE_STORE`]; the tests pass
/// short ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Bounds {
    /// The longest wait for the next finished call.
    pub(super) call: Duration,
    /// The longest wait for the whole operation.
    pub(super) operation: Duration,
}

impl Bounds {
    /// [`CALL_BOUND`] and [`OPERATION_DEADLINE`].
    pub(super) const OF_THE_STORE: Self = Self {
        call: CALL_BOUND,
        operation: OPERATION_DEADLINE,
    };
}

/// What the worker tells the caller.
enum Report<Answer> {
    /// One keychain call finished.
    Call,
    /// The operation finished with this answer.
    Done(Result<Answer, CallFailure>),
}

/// The handle the body of an operation reports each finished keychain call through.
pub(super) struct Calls<Answer> {
    sender: Sender<Report<Answer>>,
}

impl<Answer> Calls<Answer> {
    /// Reports one finished keychain call, so the caller's wait for the next one starts again.
    /// A caller that already left is no error: the worker goes on and its answer is dropped.
    pub(super) fn finished(&self) {
        // A failed send means the caller left past a bound; nothing waits for the report.
        let _ = self.sender.send(Report::Call);
    }
}

/// Runs `body` on a new worker thread within `bounds` and returns its answer.
///
/// # Errors
///
/// [`CallFailure::NoWorker`] when the thread cannot start, [`CallFailure::Bound`] past a bound,
/// [`CallFailure::UNCLASSIFIED`] when the worker ends without an answer (a panic), and the
/// failure of `body`.
pub(super) fn run_bounded<Answer, Body>(bounds: Bounds, body: Body) -> Result<Answer, CallFailure>
where
    Answer: Send + 'static,
    Body: FnOnce(&Calls<Answer>) -> Result<Answer, CallFailure> + Send + 'static,
{
    let started = Instant::now();
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name(WORKER_NAME.to_owned())
        .spawn(move || {
            let calls = Calls { sender };
            let answer = body(&calls);
            // A failed send means the caller left past a bound: the answer drops here.
            let _ = calls.sender.send(Report::Done(answer));
        })
        .map_err(|_| CallFailure::NoWorker)?;
    let deadline = started + bounds.operation;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(CallFailure::Bound);
        }
        match receiver.recv_timeout(left.min(bounds.call)) {
            Ok(Report::Call) => {}
            Ok(Report::Done(answer)) => return answer,
            Err(RecvTimeoutError::Timeout) => return Err(CallFailure::Bound),
            Err(RecvTimeoutError::Disconnected) => return Err(CallFailure::UNCLASSIFIED),
        }
    }
}

#[cfg(test)]
mod tests;
