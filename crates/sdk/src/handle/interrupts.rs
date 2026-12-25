// SPDX-License-Identifier: AGPL-3.0-only
//! What can happen to the owner thread while a command runs: the shutdown request, the request to
//! delete the profile, the caller who stopped waiting, the re-check of the own device list,
//! which runs beside every command and never waits behind one, and the store or the deletion of an
//! unsent text and the reads of the profile, which wait behind no command and cut none (ADR 0028
//! section 2.9, "Caller cancels", "Shutdown and drop order", "Re-check beside every command" and
//! "Reads beside every command").

use std::{
    convert::Infallible,
    future::Future,
    pin::{Pin, pin},
};

use tokio::task::yield_now;

use super::{
    command::Reply,
    deletion::{DeletionRequest, Deletions},
    local_read::{LocalRead, LocalReads},
    unsent::UnsentServer,
    wire::Wire,
};
use crate::closing::Closing;

/// How far a command may be cut short once it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Care {
    /// The command runs to its end, also when its caller left: a half-sent message whose outcome
    /// nobody can learn is worse than a late reply. A close does not cut it: it ends the node
    /// requests of the command, which then ends as it does with a node that is gone. The delete of
    /// many message requests asks for the close itself and rolls back. While the handle runs it is
    /// bounded by the timeout of each dial and request, times the dials
    /// and requests it makes, for `link_send` by the retries of the send (nine puts, 20 s
    /// apart), and for `send`, `accept`, `resend_queued`, the publication, withdrawal, rename and
    /// due renewal of a username and the publication of the own profile by at most 10 s more, their
    /// wait for the first check of the own device list.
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
    pub(super) shutdown: Closing,
    pub(super) deletions: Deletions<'messenger>,
    pub(super) unsent: UnsentServer<'messenger>,
    pub(super) reads: LocalReads<'messenger>,
}

/// What a command that runs does with a request to delete the profile.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnDeletion {
    /// The password is checked at once, and only a right one cuts the command.
    Decide,
    /// The request waits until the command ended.
    Wait,
    /// The request is refused at once: the command may take minutes.
    Refuse,
}

impl<'messenger> Interrupts<'messenger> {
    /// The signals of a session, with no re-check running and no reads.
    pub(super) fn new(
        shutdown: Closing,
        deletions: Deletions<'messenger>,
        unsent: UnsentServer<'messenger>,
    ) -> Self {
        Self {
            recheck: Recheck::stopped(),
            shutdown,
            deletions,
            unsent,
            reads: LocalReads::none(),
        }
    }

    /// These signals with `reads` answered beside every command.
    pub(super) fn answering(self, reads: LocalReads<'messenger>) -> Self {
        Self { reads, ..self }
    }

    /// The one door to the server of the reads. Once the handle ends or a deletion of the profile
    /// was allowed `read` drops here unread, so its caller gets `Closed`: asked for each read after
    /// it left the queue, because a [`Care::Whole`] command does not wake at a shutdown.
    ///
    /// Else a request on an unsent text that waits runs first: its channel has one place, so one
    /// that was asked before `read` was served already or waits there now. Then `read` runs, and the
    /// owner thread yields once to its runtime, so many waiting reads never hold up a task that the
    /// running command waits for.
    pub(super) async fn serve(&mut self, read: LocalRead) {
        if self.shutdown.is_requested() || self.deletions.is_allowed() {
            return;
        }
        self.unsent.serve_a_waiting_request();
        self.reads.run(read);
        yield_now().await;
    }

    /// Answers one read that waits now, if any: what the session does after each command, so
    /// commands that follow one another never keep the reads waiting.
    pub(super) async fn serve_a_waiting_read(&mut self) {
        if let Some(read) = self.reads.waiting() {
            self.serve(read).await;
        }
    }

    /// Whether the command should not go on: shutdown was requested or `reply` has no caller left,
    /// read now. Asked by a [`Care::Whole`] command at the points before an effect that cannot be
    /// taken back.
    pub(super) fn is_cut<T: Wire>(&self, reply: &Reply<T>) -> bool {
        self.shutdown.is_requested() || reply.caller_gone()
    }

    /// Checks the password of a request to delete the profile ([`Deletions::decide`]).
    pub(super) fn decide(&mut self, request: DeletionRequest) {
        let shutdown = &self.shutdown;
        self.deletions.decide(request, || shutdown.is_requested());
    }

    /// Runs `operation` while the re-check advances, until it ends or, when `care` allows it, until
    /// shutdown is requested, a deletion of the profile is allowed or `reply` has no caller left.
    /// `None` when it was cut short. A request on an unsent text and a read of the profile are
    /// served meanwhile, whatever `care` is, and change nothing of the operation.
    pub(super) async fn drive<T: Wire, Output>(
        &mut self,
        care: Care,
        reply: &mut Reply<T>,
        operation: impl Future<Output = Output>,
    ) -> Option<Output> {
        let on_deletion = match care {
            Care::Whole => OnDeletion::Wait,
            Care::Interruptible => OnDeletion::Decide,
        };
        self.drive_with(care, on_deletion, reply, operation).await
    }

    /// [`Interrupts::drive`] for the send of a linking, which can take minutes: a request to
    /// delete the profile is refused meanwhile, so nobody waits for it without an answer.
    pub(super) async fn drive_linking_send<T: Wire, Output>(
        &mut self,
        care: Care,
        reply: &mut Reply<T>,
        operation: impl Future<Output = Output>,
    ) -> Option<Output> {
        self.drive_with(care, OnDeletion::Refuse, reply, operation)
            .await
    }

    async fn drive_with<T: Wire, Output>(
        &mut self,
        care: Care,
        on_deletion: OnDeletion,
        reply: &mut Reply<T>,
        operation: impl Future<Output = Output>,
    ) -> Option<Output> {
        let mut operation = pin!(operation);
        loop {
            let request = tokio::select! {
                biased;
                never = self.recheck.advance() => match never {},
                // Before the operation: a command that may be cut never sees the wire error that
                // the close gives its requests (`handle/shared.rs`).
                () = cut_short(&mut self.shutdown, reply, care) => return None,
                output = &mut operation => return Some(output),
                request = self.unsent.asked() => {
                    self.unsent.serve_one(request).await;
                    continue;
                }
                request = self.deletions.asked(), if on_deletion != OnDeletion::Wait => request,
                // Last, so the operation is polled between two reads. The branch is off once every
                // handle is gone: the queue then gives `None` at once, for ever.
                Some(read) = self.reads.asked() => {
                    self.serve(read).await;
                    continue;
                }
            };
            if on_deletion == OnDeletion::Refuse {
                request.refuse_during_a_linking_send();
                continue;
            }
            self.decide(request);
            if self.deletions.is_allowed() {
                return None;
            }
        }
    }
}

/// Completes when the command may be cut short and a reason holds; pends for ever for
/// [`Care::Whole`].
async fn cut_short<T: Wire>(shutdown: &mut Closing, reply: &mut Reply<T>, care: Care) {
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
