// SPDX-License-Identifier: AGPL-3.0-only
//! How the linking commands wait: for a line of standard input, for the node,
//! for a deadline and for Ctrl-C at once.
//!
//! A read of standard input blocks, so it runs on a thread of its own
//! ([`on_thread`]) and the command waits for its result beside a timer: a
//! deadline of the SDK (the 10 minutes after the acceptance or the send, the
//! 12 minutes of the new device's wait) ends the wait and wipes what the side
//! holds without waiting for the line (spec section 3.2, "Linking a device";
//! ADR 0025 sections 2.8.4 and 2.8.5). The deadline itself is the SDK's: this
//! module only asks it every [`TICK`]. A thread left blocked on a read ends
//! with the process.
//!
//! Ctrl-C is caught once for the whole command ([`Interrupt::catch`]), before
//! the first request leaves, so a cancel is a typed outcome with its line and
//! exit code 1, never a kill that leaves the invitation at the node.

use std::{
    future::Future,
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::sync::{oneshot, watch};

/// How often a wait asks the SDK whether its deadline is over.
pub const TICK: Duration = Duration::from_secs(1);

/// What a wait for a line ended with.
///
/// No `Debug`: a read of the gate holds the password.
pub enum Waited<T, E> {
    /// The read ended (an answer, the end of input or a failed read).
    Read(T),
    /// The deadline is over, for this reason; nothing more is read.
    Over(E),
    /// Ctrl-C came first; nothing more is read.
    Interrupted,
}

/// Ctrl-C, caught for the whole command. Cloneable; every clone sees the one
/// signal.
#[derive(Clone)]
pub struct Interrupt(watch::Receiver<bool>);

impl Interrupt {
    /// Catches Ctrl-C from this call on, on the current runtime. A platform
    /// where the signal cannot be caught keeps its default (the process ends).
    #[must_use]
    pub fn catch() -> Self {
        let (sender, receiver) = watch::channel(false);
        // `ctrl_c` installs its handler at its first poll: it is polled once
        // here, so Ctrl-C is caught from this call and not only from the first
        // poll of the task, which may come after the first request left.
        let mut signal = Box::pin(tokio::signal::ctrl_c());
        let first = signal
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        tokio::spawn(async move {
            let caught = match first {
                Poll::Ready(result) => result,
                Poll::Pending => signal.await,
            };
            if caught.is_ok() {
                let _ = sender.send(true);
            }
            // Keep the sender, so a receiver never reads a closed channel as
            // a signal.
            std::future::pending::<()>().await;
        });
        Self(receiver)
    }

    /// An interrupt that never comes, for the tests.
    #[cfg(test)]
    #[must_use]
    pub fn never() -> Self {
        let (sender, receiver) = watch::channel(false);
        std::mem::forget(sender);
        Self(receiver)
    }

    /// An interrupt that the test raises through the returned sender, for the
    /// tests that run a wait for a while and end it when they choose.
    #[cfg(test)]
    #[must_use]
    pub fn on_demand() -> (Self, watch::Sender<bool>) {
        let (sender, receiver) = watch::channel(false);
        (Self(receiver), sender)
    }

    /// An interrupt that has come already, for the tests.
    #[cfg(test)]
    #[must_use]
    pub fn already() -> Self {
        let (sender, receiver) = watch::channel(true);
        std::mem::forget(sender);
        Self(receiver)
    }

    /// Resolves once Ctrl-C was pressed.
    pub async fn wait(&mut self) {
        if self.0.wait_for(|pressed| *pressed).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether Ctrl-C was pressed already.
    #[must_use]
    pub fn came(&self) -> bool {
        *self.0.borrow()
    }
}

/// Runs the blocking `read` on a thread of its own; the receiver gets its
/// result, or an error when the thread ended without one.
pub fn on_thread<T: Send + 'static>(
    read: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (sender, receiver) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = sender.send(read());
    });
    receiver
}

/// A deadline of the SDK that a wait asks every [`TICK`]: `Some` once it is
/// over (the SDK has then wiped what it held), with what ended it.
pub trait Deadline {
    /// What the SDK says ended the wait.
    type End;

    /// Asks the SDK whether the deadline is over.
    fn check(&mut self) -> impl Future<Output = Option<Self::End>>;
}

/// The wait of a read that no deadline of the SDK ends (the code line, the
/// answer to the check code and the password of the send: the send itself
/// checks the age of the bundle again, ADR 0025 section 2.7, E6).
pub struct NoDeadline;

impl Deadline for NoDeadline {
    type End = std::convert::Infallible;

    fn check(&mut self) -> impl Future<Output = Option<Self::End>> {
        std::future::ready(None)
    }
}

/// Waits for the future that `start` makes (a read on a thread), Ctrl-C, and
/// the deadline, which is asked every [`TICK`], whichever comes first. The
/// deadline is asked once before `start` runs, so a wait whose deadline is
/// already over reads nothing.
pub async fn race<T, R, D>(
    start: impl FnOnce() -> R,
    interrupt: &mut Interrupt,
    deadline: &mut D,
) -> Waited<T, D::End>
where
    R: Future<Output = T>,
    D: Deadline,
{
    if interrupt.came() {
        return Waited::Interrupted;
    }
    if let Some(end) = deadline.check().await {
        return Waited::Over(end);
    }
    let read = start();
    tokio::pin!(read);
    loop {
        tokio::select! {
            biased;
            () = interrupt.wait() => return Waited::Interrupted,
            value = &mut read => return Waited::Read(value),
            () = tokio::time::sleep(TICK) => {
                if let Some(end) = deadline.check().await {
                    return Waited::Over(end);
                }
            }
        }
    }
}

/// Standard input, lent to a thread of its own for each read, so that a wait
/// for a line can end without it ([`race`]). The source comes back with the
/// result of the read; a read that a deadline or Ctrl-C ended keeps it, and no
/// later read happens.
pub struct Lines<S> {
    source: Option<S>,
}

impl<S: Send + 'static> Lines<S> {
    /// Lines over `source`.
    #[must_use]
    pub const fn new(source: S) -> Self {
        Self {
            source: Some(source),
        }
    }

    /// Runs `read` on the source, on a thread of its own. `None` when the
    /// source is gone (an earlier read did not end) or the thread ended
    /// without a result.
    pub async fn read<T: Send + 'static>(
        &mut self,
        read: impl FnOnce(&mut S) -> T + Send + 'static,
    ) -> Option<T> {
        let mut source = self.source.take()?;
        let (source, value) = on_thread(move || {
            let value = read(&mut source);
            (source, value)
        })
        .await
        .ok()?;
        self.source = Some(source);
        Some(value)
    }

    /// The source, when no read holds it.
    #[cfg(test)]
    pub fn into_inner(self) -> Option<S> {
        self.source
    }
}

/// Waits for `work` (a request to a node) or Ctrl-C, whichever comes first.
/// `None` means Ctrl-C came; `work` is then dropped, which closes its
/// connection.
pub async fn or_interrupt<T>(
    work: impl Future<Output = T>,
    interrupt: &mut Interrupt,
) -> Option<T> {
    if interrupt.came() {
        return None;
    }
    tokio::select! {
        biased;
        () = interrupt.wait() => None,
        value = work => Some(value),
    }
}
