// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy button on the system pasteboard: the one caller of
//! `pigeon_platform::clipboard::write_public_text`.
//!
//! The platform call blocks, without a bound when the display server hangs. It
//! runs on a thread of its own that nothing joins: neither the window nor the
//! end of the app waits for it.
//!
//! At most one write runs and one press waits. A newer press takes the place
//! of the one that waits, so the last press is the last write: two writes at
//! the same time, or a dropped press, could leave another value on the
//! pasteboard than the one the person pressed last.
//!
//! Every way to lose a write (a thread that does not start, a panic, a press
//! that lost its place) drops the reply of the press, and a dropped reply is
//! [`NotCopied`].

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_platform::clipboard::{ClipboardFault, write_public_text};
use tokio::sync::oneshot;

use super::own_thread::{Spawn, own_thread};
use crate::port::first_run::PortFuture;
use crate::port::public_copy::{NotCopied, PublicCopy, PublicPasteboard};

/// The name of the thread that writes.
const THREAD_NAME: &str = "pigeon-public-copy";

/// The write of the platform, or the one a test puts in its place.
type Write = dyn Fn(&str) -> Result<(), ClipboardFault> + Send + Sync;

/// One press: the value and who waits for the answer.
struct Press {
    value: PublicCopy,
    reply: oneshot::Sender<Result<(), NotCopied>>,
}

/// Where the writes are.
enum Turn {
    /// No write runs.
    Idle,
    /// A write runs. The press that comes after it, if any.
    Running(Option<Press>),
}

/// What the presses and the thread share.
struct Shared {
    /// Never held during a platform call: a press must not wait for a write.
    turn: Mutex<Turn>,
    write: Box<Write>,
    spawn: Spawn,
}

impl Shared {
    fn turn(&self) -> MutexGuard<'_, Turn> {
        // The value is replaced whole, so a panic leaves nothing to distrust.
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The system pasteboard for public values. One for the process.
pub struct SystemPasteboard {
    shared: Arc<Shared>,
}

impl SystemPasteboard {
    /// The pasteboard of the system.
    #[must_use]
    pub(super) fn new() -> Self {
        Self::over(write_public_text, own_thread)
    }

    /// The same turns over the write `write`, on the threads that `spawn`
    /// starts.
    fn over(
        write: impl Fn(&str) -> Result<(), ClipboardFault> + Send + Sync + 'static,
        spawn: Spawn,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                turn: Mutex::new(Turn::Idle),
                write: Box::new(write),
                spawn,
            }),
        }
    }
}

impl PublicPasteboard for SystemPasteboard {
    fn copy(&self, value: PublicCopy) -> PortFuture<Result<(), NotCopied>> {
        let (reply, answer) = oneshot::channel();
        if let Some(first) = queue(&self.shared, Press { value, reply }) {
            let running = Running(Some(Arc::clone(&self.shared)));
            // When the thread does not start, the closure is dropped with the
            // press and the guard.
            let _ =
                (self.shared.spawn)(THREAD_NAME, Box::new(move || write_in_turn(running, first)));
        }
        Box::pin(async move { answer.await.unwrap_or(Err(NotCopied)) })
    }
}

/// Puts `press` in line. Gives it back when no write runs: the caller then
/// starts the thread, and the state already says that one runs.
fn queue(shared: &Shared, press: Press) -> Option<Press> {
    let mut turn = shared.turn();
    let (first, lost) = match &mut *turn {
        Turn::Idle => {
            *turn = Turn::Running(None);
            (Some(press), None)
        }
        Turn::Running(waiting) => (None, waiting.replace(press)),
    };
    // The reply of a press that lost its place wakes a task: not under the lock.
    drop(turn);
    drop(lost);
    first
}

/// Writes `first`, then the press that waits, until none does.
fn write_in_turn(running: Running, first: Press) {
    // Dropped after `running` when a write panics: the state is idle before
    // the person reads "not copied", so the next press writes again.
    let mut press = first;
    let mut running = running;
    while let Some(shared) = running.0.as_deref() {
        let written = (shared.write)(text_of(&press.value)).map_err(|_| NotCopied);
        // Nobody listens any more when the page is gone.
        let _ = press.reply.send(written);
        match running.next() {
            Some(waiting) => press = waiting,
            None => return,
        }
    }
}

/// The text that goes to the pasteboard for `value`.
fn text_of(value: &PublicCopy) -> &str {
    match value {
        PublicCopy::NodeId(id) => id.text(),
    }
}

/// A write runs. Dropping it on any way out that [`Running::next`] did not
/// take, a panic or a thread that did not start, sets the state to idle and
/// drops the press that waits.
struct Running(Option<Arc<Shared>>);

impl Running {
    /// The press that waits, or `None` when the state is idle now. One look at
    /// the state does both, else a press between the two would be lost.
    fn next(&mut self) -> Option<Press> {
        let shared = self.0.as_deref()?;
        let mut turn = shared.turn();
        if let Turn::Running(waiting) = &mut *turn
            && let Some(press) = waiting.take()
        {
            return Some(press);
        }
        *turn = Turn::Idle;
        drop(turn);
        // From here the state belongs to the next press.
        self.0 = None;
        None
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            let left = std::mem::replace(&mut *shared.turn(), Turn::Idle);
            drop(left);
        }
    }
}

#[cfg(test)]
mod tests;
