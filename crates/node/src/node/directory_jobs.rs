// SPDX-License-Identifier: AGPL-3.0-only
//! Running directory requests off the event loop of the swarm.
//!
//! A directory request can verify an ML-DSA-65 signature and wait for the
//! database write lock (up to 5 seconds, ADR 0014 section 2.5, "The node write
//! path"). Run on the event loop it would stop every connection of the node, so
//! the request runs on the blocking pool and its answer comes back through a
//! channel to the loop, which owns the response channel of the stream.
//!
//! **How many run at once is bounded here (PS-397, spec 4.5).** The per-connection
//! request bucket and the connection limits bound the arrivals; this bounds what
//! those let through. A request takes a slot of its class before any task is
//! spawned, and a request that finds its class full is dropped unanswered, like
//! one over the rate: the stream ends with no bytes, so a flood of requests that
//! park on the verification gate or on the database writer cannot grow the
//! memory of queued requests without limit. There are two classes, publishes
//! and fetches, so a flood of publishes never takes a slot a fetch needs (a
//! fetch never waits for a verification permit). The slot returns when the loop
//! has taken the answer, not when the work ends. A bounded number of blocking
//! threads alone would not bound this: the pending queue of the tokio runtime
//! is unbounded, so `main` sets the thread cap to the two bounds plus the
//! sweep ([`VerificationLimits::blocking_threads`]), and no job waits there.
//!
//! **Before the job slot, the share of the source prefix (PS-399, spec 4.5).** A
//! publish first takes a place in the share of its source prefix
//! ([`DirectoryService::admit`]); one over its share is dropped unanswered with no
//! job slot, no place in the verification queue and no permit, so a single prefix
//! cannot fill the publish job slots or the queue places with publishes that
//! every other prefix shares. A fetch takes no share, and neither does an
//! unreadable request, which takes a publish-class job slot all the same (it
//! costs no work, but it is no fetch), so that class is bounded for it by the job
//! bound and the connection limits only. The place is held by the job slot and returns with it, when the
//! loop has taken the answer, and on an unwind too.

use std::sync::Arc;

use libp2p::request_response::ResponseChannel;
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::directory::{Admitted, DirectoryService, Requester, ShareHold};

/// The two classes of directory request that have a job bound of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobClass {
    /// A request that can verify a signature and take the write lock: every
    /// publish, and a request that is not readable (which costs no work but is
    /// no fetch).
    Publish,
    /// A request that only reads: it never waits for a verification permit.
    Fetch,
}

impl JobClass {
    /// The class of `request`. The `match` has no catch-all arm, so a new kind
    /// of request does not compile until it has a class.
    pub(super) const fn of(request: &DirectoryRequest) -> Self {
        match request {
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::PublishBundle(_)
            | DirectoryRequest::PublishPrekeys(_)
            | DirectoryRequest::Unreadable(_) => Self::Publish,
            DirectoryRequest::FetchRecord { .. } | DirectoryRequest::FetchBundle { .. } => {
                Self::Fetch
            }
        }
    }
}

/// The job slots of the two classes. A slot is held by a [`JobSlot`].
#[derive(Clone, Debug)]
pub(super) struct JobSlots {
    publish: Arc<Semaphore>,
    fetch: Arc<Semaphore>,
}

impl JobSlots {
    /// `per_class` slots for each of the two classes (`--max-directory-jobs`).
    pub(super) fn new(per_class: usize) -> Self {
        Self {
            publish: Arc::new(Semaphore::new(per_class)),
            fetch: Arc::new(Semaphore::new(per_class)),
        }
    }

    /// A slot of `class`, or `None` when the class is full: the caller drops the
    /// request unanswered. Never waits.
    pub(super) fn try_take(&self, class: JobClass) -> Option<JobSlot> {
        let semaphore = match class {
            JobClass::Publish => &self.publish,
            JobClass::Fetch => &self.fetch,
        };
        semaphore
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|permit| JobSlot {
                _permit: permit,
                _share: None,
            })
    }
}

/// One taken job slot, with the share of the source prefix its request holds, if
/// any; both return when this is dropped.
#[derive(Debug)]
pub(super) struct JobSlot {
    _permit: OwnedSemaphorePermit,
    _share: Option<ShareHold>,
}

impl JobSlot {
    /// This slot, now also holding `share`: they return together, when the loop
    /// has taken the answer, and on an unwind too.
    pub(super) fn holding(self, share: ShareHold) -> Self {
        Self {
            _share: Some(share),
            ..self
        }
    }
}

/// An answer ready to be sent on the stream it belongs to, or the end of a
/// stream that gets none. `C` is the channel of the stream: a
/// `ResponseChannel` in the node, anything in a test, which has no swarm.
pub(super) struct Finished<C = ResponseChannel<DirectoryResponse>> {
    pub(super) channel: C,
    /// `None` ends the stream with no bytes: the gate was full and the request
    /// was dropped (spec 4.5).
    pub(super) response: Option<DirectoryResponse>,
    /// Held until the loop has taken the answer, so a slot is not free while its
    /// request still waits to be sent.
    pub(super) slot: JobSlot,
}

/// The directory service of a node, if it serves one, and the way its answers
/// return to the swarm loop.
pub(super) struct DirectoryJobs<C = ResponseChannel<DirectoryResponse>> {
    service: Option<DirectoryService>,
    slots: JobSlots,
    finished_sender: mpsc::UnboundedSender<Finished<C>>,
    finished: mpsc::UnboundedReceiver<Finished<C>>,
}

impl<C: Send + 'static> DirectoryJobs<C> {
    /// A node that serves no directory: requests on the protocol get no answer.
    /// `per_class` is the job bound of each class.
    pub(super) fn none(per_class: usize) -> Self {
        let (finished_sender, finished) = mpsc::unbounded_channel();
        Self {
            service: None,
            slots: JobSlots::new(per_class),
            finished_sender,
            finished,
        }
    }

    /// Serve the directory with `service`.
    pub(super) fn serve(&mut self, service: DirectoryService) {
        self.service = Some(service);
    }

    /// Starts answering `request`. Without a service, when a publish finds the
    /// share of its source prefix in flight, or when its class is full, the
    /// channel is dropped, which ends the stream with no answer, as a request over
    /// the rate.
    pub(super) fn start(&self, requester: Requester, request: DirectoryRequest, channel: C) {
        let Some(service) = self.service.clone() else {
            return;
        };
        let class = JobClass::of(&request);
        // On the loop, before any task exists: a flood costs no task, no thread
        // and no memory beyond this request. The share of the source prefix comes
        // first, so a prefix over its share takes no job slot (PS-399); a refusal
        // below drops `share` with this frame, so a publish the job bound refuses
        // gives its place back.
        let Some(Admitted { request, share }) = service.admit(&requester, request) else {
            return;
        };
        let Some(slot) = self.slots.try_take(class) else {
            return;
        };
        let slot = slot.holding(share);
        self.spawn(slot, channel, move || service.handle(&requester, request));
    }

    /// Runs `job` on the blocking pool and queues its answer, with `slot` and
    /// `channel`, for the loop. The slot goes with the answer, not before it.
    fn spawn(
        &self,
        slot: JobSlot,
        channel: C,
        job: impl FnOnce() -> Option<DirectoryResponse> + Send + 'static,
    ) {
        let finished = self.finished_sender.clone();
        tokio::spawn(async move {
            let response = run_blocking(job).await;
            // The loop owns the receiver; it is gone only when the node stops.
            let _ = finished.send(Finished {
                channel,
                response: response.map(sendable),
                slot,
            });
        });
    }

    /// The next answer that is ready. Never ends: this struct keeps a sender.
    pub(super) async fn next_finished(&mut self) -> Option<Finished<C>> {
        self.finished.recv().await
    }
}

/// `response`, or `INTERNAL` if it cannot be encoded within its caps (a store
/// that returned more than the protocol can carry).
fn sendable(response: DirectoryResponse) -> DirectoryResponse {
    if response.encode().is_ok() {
        response
    } else {
        tracing::error!("a directory answer does not fit the protocol caps");
        DirectoryResponse::error(ErrorCode::Internal)
    }
}

/// Runs `job` on the blocking pool. A job that panics (a store that broke an
/// invariant) is answered `INTERNAL` instead of leaving the stream unanswered;
/// a job that returns `None` is dropped unanswered.
async fn run_blocking(
    job: impl FnOnce() -> Option<DirectoryResponse> + Send + 'static,
) -> Option<DirectoryResponse> {
    tokio::task::spawn_blocking(job).await.unwrap_or_else(|_| {
        tracing::error!("a directory request panicked in the record store");
        Some(DirectoryResponse::error(ErrorCode::Internal))
    })
}

#[cfg(test)]
mod tests;
