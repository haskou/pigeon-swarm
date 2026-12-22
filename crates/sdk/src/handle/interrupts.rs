// SPDX-License-Identifier: AGPL-3.0-only
//! What can happen to the owner thread while a command runs: the shutdown request, the caller who
//! stopped waiting, and the re-check of the own device list, which runs beside every command and
//! never waits behind one (ADR 0028 section 2.9, "Caller cancels" and
//! "Re-check beside every command").

use std::{
    convert::Infallible,
    future::Future,
    pin::{Pin, pin},
};

use super::{command::Reply, lifecycle::Shutdown, wire::Wire};

/// How far a command may be cut short once it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Care {
    /// The command runs to its end: a half-sent message whose outcome nobody can learn is worse
    /// than a late reply. It is bounded by the timeout of each dial and request, times the dials
    /// and requests it makes, for `link_send` by the retries of the send (nine puts, 20 s
    /// apart), and for `send`, `accept` and `resend_queued` by at most 10 s more, their wait for
    /// the first check of the own device list.
    Whole,
    /// The command is dropped when shutdown is requested or the caller stopped waiting. It has no
    /// effect that cannot be left for the next call: a read, a rotation run (which resumes), the
    /// fetch of an offer (which places nothing until it ends).
    Interruptible,
}

/// The running re-check of the own device list, if any, as a future that never ends by itself.
pub(super) struct Recheck<'messenger> {
    running: Option<Pin<Box<dyn Future<Output = ()> + 'messenger>>>,
}

impl<'messenger> Recheck<'messenger> {
    /// No re-check is running.
    pub(super) const fn stopped() -> Self {
        Self { running: None }
    }

    /// Whether a re-check is running.
    pub(super) const fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Starts `run`, a re-check that ends only when it is dropped.
    pub(super) fn start(&mut self, run: Pin<Box<dyn Future<Output = ()> + 'messenger>>) {
        self.running = Some(run);
    }

    /// Ends the re-check: it is dropped where it stands, its schedule is local to it.
    pub(super) fn stop(&mut self) {
        self.running = None;
    }

    /// Drives the re-check; pends for ever when none runs. Polled beside every command.
    pub(super) async fn advance(&mut self) -> Infallible {
        if let Some(run) = self.running.as_mut() {
            run.as_mut().await;
            self.running = None;
        }
        std::future::pending().await
    }
}

/// The signals every command is driven under.
pub(super) struct Interrupts<'messenger> {
    pub(super) recheck: Recheck<'messenger>,
    pub(super) shutdown: Shutdown,
}

impl Interrupts<'_> {
    /// Whether the command should not go on: shutdown was requested or `reply` has no caller left,
    /// read now. Asked by a [`Care::Whole`] command at the points before an effect that cannot be
    /// taken back.
    pub(super) fn is_cut<T: Wire>(&self, reply: &Reply<T>) -> bool {
        self.shutdown.is_requested() || reply.caller_gone()
    }

    /// Runs `operation` while the re-check advances, until it ends or, when `care` allows it,
    /// until shutdown is requested or `reply` has no caller left. `None` when it was cut short.
    pub(super) async fn drive<T: Wire, Output>(
        &mut self,
        care: Care,
        reply: &mut Reply<T>,
        operation: impl Future<Output = Output>,
    ) -> Option<Output> {
        let mut operation = pin!(operation);
        tokio::select! {
            biased;
            never = self.recheck.advance() => match never {},
            output = &mut operation => Some(output),
            () = cut_short(&mut self.shutdown, reply, care) => None,
        }
    }
}

/// Completes when the command may be cut short and a reason holds; pends for ever for
/// [`Care::Whole`].
async fn cut_short<T: Wire>(shutdown: &mut Shutdown, reply: &mut Reply<T>, care: Care) {
    match care {
        Care::Whole => std::future::pending().await,
        Care::Interruptible => {
            tokio::select! {
                () = shutdown.fired() => {}
                () = reply.closed() => {}
            }
        }
    }
}
