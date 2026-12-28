// SPDX-License-Identifier: AGPL-3.0-only
//! Running directory requests off the event loop of the swarm. A request can verify
//! an ML-DSA-87 signature and wait for the database write lock (ADR 0014 section
//! 2.5), so it runs on the blocking pool and its answer comes back through a channel
//! to the loop, which owns the response channel of the stream.
//!
//! **How many run at once is bounded here (spec 4.5).** A request takes a slot of
//! its class (publish or fetch) before any task is spawned; one that finds its class
//! full is dropped unanswered, so a flood cannot grow the memory of queued requests.
//! The slot returns when the loop has taken the answer. A publish first takes a place
//! in its prefix's share ([`DirectoryService::admit`]), so one prefix cannot fill the
//! publish slots; a fetch and an unreadable request take none. The answer reserve of the byte
//! budgets ([`super::directory_budget`], ADR 0021 section 2.14) is taken after the
//! slot; no room drops the request unanswered. `main` sets the blocking-thread cap to
//! the two bounds plus the sweep ([`VerificationLimits::blocking_threads`]).

use std::sync::Arc;

use libp2p::{request_response::ResponseChannel, swarm::ConnectionId};
use pigeon_crypto::network_access_proof::ProvenDevice;
use pigeon_net::{budget::Reserve, directory::codec::DirectoryAnswer};
use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, ErrorCode, limits::MAX_PROVE_ACCESS_RESPONSE_BYTES,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::{
    directory_budget::{DirectoryResponseBudget, answer_reserve},
    drop_summary::DirectoryDrops,
    response_budget::ResponseHold,
};
use crate::{
    config::DirectoryBudgets,
    connection_gate::SourceKeys,
    directory::{Admitted, AdmittedRequest, DirectoryService, Requester, ShareHold},
    networks::{Answered, Floor, Routed, Settled},
};

/// The two classes of directory request that have a job bound of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobClass {
    /// A request that can verify a signature and take the write lock: every
    /// publish, the proof of an account (which writes nothing), and a request that is
    /// not readable (which costs no work but is no fetch).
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
            | DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => Self::Publish,
            DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. } => Self::Fetch,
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
pub(super) struct Finished<C = ResponseChannel<DirectoryAnswer>> {
    pub(super) channel: C,
    /// `None` ends the stream with no bytes: the gate was full and the request
    /// was dropped (spec 4.5).
    pub(super) response: Option<DirectoryResponse>,
    /// Held until the loop has taken the answer, so a slot is not free while its
    /// request still waits to be sent.
    /// `None` for a refusal that waited for its floor: it gave the slot back first.
    pub(super) slot: Option<JobSlot>,
    /// The reserve of the response budget. It goes with the answer to the codec,
    /// which drops it when the write ends, and not before: it is not dropped
    /// when the job ends. `None` as for the slot.
    hold: Option<ResponseHold>,
    /// The connection whose account proof this answers, and the device it proved.
    pub(super) proved: Option<(ConnectionId, ProvenDevice)>,
}

/// What a job gives back.
struct Worked {
    response: Option<DirectoryResponse>,
    /// The floor of the answer, if it waits.
    floor: Option<Floor>,
    proved: Option<(ConnectionId, ProvenDevice)>,
}

impl Worked {
    const fn answered(response: Option<DirectoryResponse>, floor: Option<Floor>) -> Self {
        Self {
            response,
            floor,
            proved: None,
        }
    }
}

impl<C> Finished<C> {
    /// The channel, the answer for the codec (which keeps the reserve until the
    /// write ends, `None` for a request that gets no answer) and the slot, which
    /// the loop returns once the swarm has the answer.
    pub(super) fn into_answer(self) -> (C, Option<DirectoryAnswer>, Option<JobSlot>) {
        let Self {
            channel,
            response,
            slot,
            hold,
            proved: _,
        } = self;
        let answer = response.map(|response| DirectoryAnswer::held(response, hold));
        (channel, answer, slot)
    }
}

/// The directory service of a node, if it serves one, and the way its answers
/// return to the swarm loop.
pub(super) struct DirectoryJobs<C = ResponseChannel<DirectoryAnswer>> {
    service: Option<DirectoryService>,
    slots: JobSlots,
    responses: DirectoryResponseBudget,
    drops: DirectoryDrops,
    finished_sender: mpsc::UnboundedSender<Finished<C>>,
    finished: mpsc::UnboundedReceiver<Finished<C>>,
}

impl<C: Send + 'static> DirectoryJobs<C> {
    /// A node that serves no directory: requests on the protocol get no answer.
    /// `per_class` is the job bound of each class, `budgets` the byte budgets.
    pub(super) fn none(per_class: usize, budgets: &DirectoryBudgets) -> Self {
        let (finished_sender, finished) = mpsc::unbounded_channel();
        Self {
            service: None,
            slots: JobSlots::new(per_class),
            responses: DirectoryResponseBudget::new(budgets),
            drops: DirectoryDrops::default(),
            finished_sender,
            finished,
        }
    }

    /// Whether this node serves `/pigeon/directory/0` at all.
    pub(super) const fn serves(&self) -> bool {
        self.service.is_some()
    }

    /// Serve the directory with `service`.
    pub(super) fn serve(&mut self, service: DirectoryService) {
        self.service = Some(service);
    }

    /// Starts answering `request`, which holds `reserve` of the read budget
    /// (`None` for a request that did not come through the node codec).
    /// Without a service, when a publish finds the share of its source prefix in
    /// flight, when its class is full, or when its answer does not fit the
    /// response budget, the channel is dropped, which ends the stream with no
    /// answer, as a request over the rate. Whatever the outcome, `request` and
    /// `reserve` are dropped when the job ends or at once if there is none.
    pub(super) fn start(
        &mut self,
        requester: Requester,
        request: DirectoryRequest,
        reserve: Option<Reserve>,
        channel: C,
    ) {
        if let Some(service) = self.service.clone() {
            let admitting = service.clone();
            let work = move |request| Worked::answered(service.handle(&requester, request), None);
            self.answer_with(&admitting, None, requester, request, reserve, channel, work);
        }
    }

    /// [`Self::start`] for a connection that named a network: `route` holds the
    /// services that may answer and the floor of a request that is not granted.
    pub(super) fn start_routed(
        &mut self,
        route: impl Into<Routed<DirectoryService>>,
        requester: Requester,
        request: DirectoryRequest,
        reserve: Option<Reserve>,
        channel: C,
    ) {
        let route = route.into();
        let (admitting, floor) = (route.refusing().clone(), route.floor());
        let work = move |request| match route.settle() {
            Settled::Answers(service, floor) => {
                Worked::answered(service.handle(&requester, request), floor)
            }
            Settled::Unread(floor) => {
                let failed = DirectoryResponse::error(ErrorCode::Internal);
                Worked::answered(Some(failed), Some(floor))
            }
        };
        self.answer_with(
            &admitting,
            Some(floor),
            requester,
            request,
            reserve,
            channel,
            work,
        );
    }

    /// Starts answering the account proof of `connection` with `check`, which gives the
    /// answer and the device that was proved. The answer always waits for the floor, and
    /// is dropped as in [`Self::start`]: the proof is spent all the same.
    pub(super) fn start_proof(
        &mut self,
        connection: ConnectionId,
        requester: Requester,
        reserve: Option<Reserve>,
        channel: C,
        check: impl FnOnce() -> (DirectoryResponse, Option<ProvenDevice>) + Send + 'static,
    ) {
        let share = self
            .service
            .as_ref()
            .and_then(|service| service.admit_proof(&requester));
        let Some(share) = share else {
            return;
        };
        let size = MAX_PROVE_ACCESS_RESPONSE_BYTES;
        let Some(held) = self.places(JobClass::Publish, share, requester.source, size) else {
            return;
        };
        let floor = Some(Floor::Always);
        self.spawn_answer(held, floor, requester.at.into(), channel, move || {
            let _reserve = reserve;
            let (response, device) = check();
            Worked {
                response: Some(response),
                floor,
                proved: device.map(|device| (connection, device)),
            }
        });
    }

    #[expect(clippy::too_many_arguments, reason = "the parts of one request, 8/7")]
    fn answer_with(
        &mut self,
        admitting: &DirectoryService,
        floor: Option<Floor>,
        requester: Requester,
        request: DirectoryRequest,
        reserve: Option<Reserve>,
        channel: C,
        work: impl FnOnce(AdmittedRequest) -> Worked + Send + 'static,
    ) {
        let class = JobClass::of(&request);
        // Read before `admit` takes the request: the answer is as big as the
        // kind of request, whoever admits it.
        let answer_bytes = answer_reserve(&request);
        // On the loop, before any task exists: a flood costs no task, no thread
        // and no memory beyond this request. The share of the source prefix comes
        // first, so a prefix over its share takes no job slot; a refusal
        // below drops `share` with this frame, so a publish the job bound refuses
        // gives its place back.
        let Some(Admitted { request, share }) = admitting.admit(&requester, request) else {
            return;
        };
        let Some(held) = self.places(class, share, requester.source, answer_bytes) else {
            return;
        };
        self.spawn_answer(held, floor, requester.at.into(), channel, move || {
            // The read reserve goes with the request, when the job is done with it.
            let _reserve = reserve;
            work(request)
        });
    }

    /// The slot of a request of `class`, which holds `share`, and the reserve of its
    /// answer; `None` when there is no room for one of them.
    fn places(
        &mut self,
        class: JobClass,
        share: ShareHold,
        source: Option<SourceKeys>,
        answer_bytes: usize,
    ) -> Option<(JobSlot, ResponseHold)> {
        let slot = self.slots.try_take(class)?.holding(share);
        // After the slot and before the task: no room for the answer ends the
        // request here, and it costs nothing more than this check.
        let hold = self.responses.try_reserve(source, answer_bytes);
        if hold.is_none() {
            self.drops.over_budget();
        }
        Some((slot, hold?))
    }

    /// Counts one request refused by the read budget, which the codec turned into
    /// [`DirectoryNodeRequest::OverBudget`](pigeon_net::directory::codec::DirectoryNodeRequest).
    pub(super) fn read_over_budget(&mut self) {
        self.drops.over_budget();
    }

    /// Writes the summary line of what was dropped, if anything, and starts the
    /// counts again.
    pub(super) fn flush_summary(&mut self) {
        self.drops.flush();
    }

    /// Runs `job` on the blocking pool and queues its answer, with the slot and the
    /// reserve of the answer in `held` and with `channel`, for the loop. The slot goes
    /// with the answer, not before it. An answer that waits for a floor, counted from the
    /// `arrival` of its request, gives both back first (ADR 0038 section 2.3); `floor` is
    /// the one of a job that panics.
    fn spawn_answer(
        &self,
        held: (JobSlot, ResponseHold),
        floor: Option<Floor>,
        arrival: tokio::time::Instant,
        channel: C,
        job: impl FnOnce() -> Worked + Send + 'static,
    ) {
        let finished = self.finished_sender.clone();
        tokio::spawn(async move {
            let Worked {
                response,
                floor,
                proved,
            } = run_blocking(job, floor).await;
            // A directory answer that has a floor waits whatever it says.
            let leaves_at = floor.and_then(|floor| floor.leaves_at(arrival, Answered::Refusal));
            let kept = match leaves_at {
                None => (Some(held.0), Some(held.1)),
                Some(moment) => {
                    drop(held);
                    tokio::time::sleep_until(moment).await;
                    (None, None)
                }
            };
            // The loop owns the receiver; it is gone only when the node stops.
            let _ = finished.send(Finished {
                channel,
                response: response.map(sendable),
                slot: kept.0,
                hold: kept.1,
                proved,
            });
        });
    }

    /// Runs `job` as the answer of a request that waits for no floor.
    #[cfg(test)]
    fn spawn(
        &self,
        slot: JobSlot,
        hold: ResponseHold,
        channel: C,
        job: impl FnOnce() -> Option<DirectoryResponse> + Send + 'static,
    ) {
        let now = tokio::time::Instant::now();
        self.spawn_answer((slot, hold), None, now, channel, || {
            Worked::answered(job(), None)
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
/// invariant) is answered `INTERNAL`, at `floor`, instead of leaving the stream
/// unanswered; a job that returns no response is dropped unanswered.
async fn run_blocking(
    job: impl FnOnce() -> Worked + Send + 'static,
    floor: Option<Floor>,
) -> Worked {
    tokio::task::spawn_blocking(job).await.unwrap_or_else(|_| {
        tracing::error!("a directory request panicked in the record store");
        Worked::answered(Some(DirectoryResponse::error(ErrorCode::Internal)), floor)
    })
}

#[cfg(test)]
mod tests;
