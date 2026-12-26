// SPDX-License-Identifier: AGPL-3.0-only
//! Running `/pigeon/mailbox/1` requests off the event loop of the swarm (ADR 0021 sections 2.3
//! and 2.14, spec 4.5). A request can verify a signature and wait for the store mutex, so it
//! runs on the blocking pool and its answer returns to the loop, which owns the response channel.
//!
//! - **Three classes with a bound each** (`--max-mailbox-register-jobs`,
//!   `--max-mailbox-write-jobs`, `--max-mailbox-read-jobs`): a request that may change a stored
//!   row is a write. [`JobClass::of`] has no catch-all arm, so a new request kind does not
//!   compile until it has a class.
//! - **Confirms hold at most a share of the write class** ([`confirm_share`]), so a holder of a
//!   mailbox key cannot keep every write slot busy and starve a `Put`.
//! - **Before the slot, on the loop**: the `Register` rate of the source prefix
//!   ([`RegisterLimiter`]); a request over it or over a full class is dropped unanswered, so a
//!   flood cannot grow the memory of queued requests. The slot returns when the loop has taken
//!   the answer, or on unwind.
//! - **Byte budgets** ([`super::mailbox_budget`]): the response reserve is taken after the slot.

use std::{sync::Arc, time::Instant};

use libp2p::{PeerId, request_response::ResponseChannel};
use pigeon_net::{budget::Reserve, mailbox_v1::Answer};
use pigeon_proto::mailbox_v1::{ErrorCode, Request, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::{
    drop_summary::JobDrops,
    mailbox_budget::{ResponseBudget, ResponseHold},
};
use crate::{
    config::{MailboxBudgets, MailboxJobLimits},
    connection_gate::SourceKeys,
    mailbox_v1::{MailboxV1Service, Peers},
    networks::{Answered, Floor, Routed, Settled, refusal_leaves_at},
    registry::rate::RegisterLimiter,
};

/// What the write class is divided by to give the confirms their share: they
/// hold at most half the write slots, and at least one (ADR 0021 section
/// 2.3).
pub(super) const CONFIRM_SHARE_DIVISOR: usize = 2;

/// The most write slots the confirms hold at once for a write class of `write`
/// slots: `max(1, write / CONFIRM_SHARE_DIVISOR)`. At `write = 1` the share is
/// the whole class: the operator chose no concurrency.
pub(super) const fn confirm_share(write: usize) -> usize {
    let share = write / CONFIRM_SHARE_DIVISOR;
    if share == 0 { 1 } else { share }
}

/// Whether `request` takes a permit of the confirm share before its write slot.
const fn takes_confirm_share(request: &Request) -> bool {
    matches!(
        request,
        Request::ConfirmMailbox(_) | Request::ConfirmIntro(_)
    )
}

/// The three classes of `/pigeon/mailbox/1` request, each with a job bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobClass {
    /// `Register`: a signature check, and for an accepted record a commit.
    Register,
    /// A request that may change a stored row. The mailbox confirm and the
    /// intro confirm are writes: they delete the rows they confirm (ADR 0021
    /// sections 2.7 and 2.8), and they hold at most the confirm share of the
    /// class.
    Write,
    /// A request whose own effect only reads or touches memory. `ReserveIntro`
    /// and `FetchLinkingBundle` first run the due linking expiry, a bounded
    /// delete of expired queues on the intro store's own connection.
    Read,
}

impl JobClass {
    /// The class of `request`. The `match` has no catch-all arm, so a new kind of
    /// request does not compile until it has a class.
    ///
    /// Every `Challenge` is a read: it issues a nonce from memory and changes no
    /// stored row. The purposes are not listed because the surface guard of the
    /// node tests lets only the reviewed handlers name the close purpose; a
    /// purpose that ever changed a stored row would have to be split out here.
    pub(super) const fn of(request: &Request) -> Self {
        match request {
            Request::Register(_) => Self::Register,
            Request::Put(_)
            | Request::PutIntro(_)
            | Request::ReadIntro(_)
            | Request::PublishLinkingBundle(_)
            | Request::CloseLinking(_)
            | Request::ConfirmLinkingIntro(_)
            | Request::ConfirmMailbox(_)
            | Request::ConfirmIntro(_) => Self::Write,
            Request::Get(_)
            | Request::ReserveIntro(_)
            | Request::FetchLinkingBundle(_)
            | Request::Challenge(_) => Self::Read,
        }
    }
}

/// The job slots of the three classes and the confirm share of the write
/// class. A slot is held by a [`JobSlot`].
#[derive(Clone, Debug)]
pub(super) struct JobSlots {
    register: Arc<Semaphore>,
    write: Arc<Semaphore>,
    read: Arc<Semaphore>,
    confirm_share: Arc<Semaphore>,
}

impl JobSlots {
    /// The slots of the bounds in `limits`.
    pub(super) fn new(limits: &MailboxJobLimits) -> Self {
        Self {
            register: Arc::new(Semaphore::new(limits.register().get())),
            write: Arc::new(Semaphore::new(limits.write().get())),
            read: Arc::new(Semaphore::new(limits.read().get())),
            confirm_share: Arc::new(Semaphore::new(confirm_share(limits.write().get()))),
        }
    }

    /// The slot `request` runs in: a permit of the confirm share first for a
    /// confirm, then a slot of its class. `None` when either is full; a share
    /// permit taken for a write slot that is full goes back at once. Never
    /// waits.
    pub(super) fn try_take_for(&self, request: &Request) -> Option<JobSlot> {
        let share = if takes_confirm_share(request) {
            Some(self.confirm_share.clone().try_acquire_owned().ok()?)
        } else {
            None
        };
        let permit = self.class_permit(JobClass::of(request))?;
        Some(JobSlot {
            _permit: permit,
            _share: share,
        })
    }

    /// A slot of `class`, or `None` when the class is full: the caller drops the
    /// request unanswered. Never waits. The node takes its slots with
    /// [`Self::try_take_for`]; this is for the tests of the bounds.
    #[cfg(test)]
    pub(super) fn try_take(&self, class: JobClass) -> Option<JobSlot> {
        self.class_permit(class).map(|permit| JobSlot {
            _permit: permit,
            _share: None,
        })
    }

    fn class_permit(&self, class: JobClass) -> Option<OwnedSemaphorePermit> {
        let semaphore = match class {
            JobClass::Register => &self.register,
            JobClass::Write => &self.write,
            JobClass::Read => &self.read,
        };
        semaphore.clone().try_acquire_owned().ok()
    }
}

/// One taken job slot, with the permit of the confirm share for a confirm;
/// both return when this is dropped.
#[derive(Debug)]
pub(super) struct JobSlot {
    _permit: OwnedSemaphorePermit,
    _share: Option<OwnedSemaphorePermit>,
}

/// The two ends of a request, owned so a job can carry them to the blocking
/// pool: this node, the peer the transport authenticated and the source prefix
/// of its address. Neither comes from the message.
#[derive(Clone, Copy, Debug)]
pub(super) struct Caller {
    pub(super) local: PeerId,
    pub(super) remote: PeerId,
    pub(super) source: Option<SourceKeys>,
    pub(super) replica_treatment: bool,
}

impl Caller {
    fn peers(&self) -> Peers<'_> {
        Peers {
            local: &self.local,
            remote: &self.remote,
            source: self.source,
            replica_treatment: self.replica_treatment,
        }
    }
}

/// An answer ready to be sent on the stream it belongs to. `C` is the channel of
/// the stream: a `ResponseChannel` in the node, anything in a test, which has no
/// swarm.
pub(super) struct Finished<C = ResponseChannel<Answer>> {
    pub(super) channel: C,
    pub(super) response: Response,
    /// Held until the loop has taken the answer, so a slot is not free while its
    /// request still waits to be sent.
    /// `None` for an answer that waited for its floor: it gave the slot back first.
    pub(super) slot: Option<JobSlot>,
    /// The reserve of the response budget, `None` for the inline `INTERNAL` of a
    /// request that found no room ([`Finished::refused`]) and for an answer that
    /// waited for its floor. It goes with the answer to the codec, which drops it
    /// when the write ends.
    hold: Option<ResponseHold>,
}

impl<C> Finished<C> {
    /// The answer of a job, with the reserve of the answer it holds.
    fn held(channel: C, response: Response, slot: JobSlot, hold: ResponseHold) -> Self {
        Self {
            channel,
            response,
            slot: Some(slot),
            hold: Some(hold),
        }
    }

    /// The inline `INTERNAL` of a request over the response budget: no job ran,
    /// no reserve is held, and the slot goes with the answer like any other.
    fn refused(channel: C, slot: JobSlot) -> Self {
        Self {
            channel,
            response: Response::Error(ErrorCode::Internal),
            slot: Some(slot),
            hold: None,
        }
    }

    /// An answer that waited for its floor with neither a slot nor a reserve.
    const fn waited(channel: C, response: Response) -> Self {
        Self {
            channel,
            response,
            slot: None,
            hold: None,
        }
    }

    /// The channel, the answer for the codec (which keeps the reserve until the
    /// write ends) and the slot, which the loop returns once the swarm has the
    /// answer.
    pub(super) fn into_answer(self) -> (C, Answer, Option<JobSlot>) {
        let Self {
            channel,
            response,
            slot,
            hold,
        } = self;
        let answer = match (response, hold) {
            (response, Some(hold)) => Answer::held(response, hold),
            (Response::Error(code), None) => Answer::inline(code),
            // An answer of the empty set to a request that needs an account: at
            // most one nonce or an empty body, so it needs no reserve.
            (response, None) => Answer::held(response, ()),
        };
        (channel, answer, slot)
    }
}

/// The mailbox service of a node, if it serves one, the `Register` limiter, and
/// the way the answers return to the swarm loop.
pub(super) struct MailboxJobs<C = ResponseChannel<Answer>> {
    service: Option<Arc<MailboxV1Service>>,
    slots: JobSlots,
    responses: ResponseBudget,
    register_limiter: RegisterLimiter,
    drops: JobDrops,
    finished_sender: mpsc::UnboundedSender<Finished<C>>,
    finished: mpsc::UnboundedReceiver<Finished<C>>,
}

impl<C: Send + 'static> MailboxJobs<C> {
    /// A node that serves no mailbox: requests on the protocol get no answer.
    pub(super) fn none(
        limits: &MailboxJobLimits,
        budgets: &MailboxBudgets,
        register_limiter: RegisterLimiter,
    ) -> Self {
        let (finished_sender, finished) = mpsc::unbounded_channel();
        Self {
            service: None,
            slots: JobSlots::new(limits),
            responses: ResponseBudget::new(budgets),
            register_limiter,
            drops: JobDrops::default(),
            finished_sender,
            finished,
        }
    }

    /// Serve `/pigeon/mailbox/1` with `service`.
    pub(super) fn serve(&mut self, service: MailboxV1Service) {
        self.service = Some(Arc::new(service));
    }

    /// Whether this node serves `/pigeon/mailbox/1` at all.
    pub(super) const fn serves(&self) -> bool {
        self.service.is_some()
    }

    /// Starts answering `request` at `now`, which holds `reserve` of the read
    /// budget (`None` for a request that did not come through the node codec).
    /// Without a service, when a `Register` is over the rate of its source
    /// prefix, or when its class is full, the channel is dropped, which ends the
    /// stream with no answer, as a request over the rate of its connection. When
    /// the answer does not fit the response budget the request is answered
    /// `INTERNAL`. Whatever the outcome, `request` and `reserve` are dropped
    /// when the job ends or at once if there is none.
    pub(super) fn start(
        &mut self,
        caller: &Caller,
        request: Request,
        reserve: Option<Reserve>,
        channel: C,
        now: Instant,
    ) {
        if let Some(service) = self.service.clone() {
            self.answer_with(
                (None, || Settled::Answers(service, None)),
                caller,
                request,
                reserve,
                channel,
                now,
            );
        }
    }

    /// [`Self::start`] for a connection that named a network: `route` holds the
    /// services that may answer and the floor of a request that is not granted.
    pub(super) fn start_routed(
        &mut self,
        route: impl Into<Routed<Arc<MailboxV1Service>>>,
        caller: &Caller,
        request: Request,
        reserve: Option<Reserve>,
        channel: C,
        now: Instant,
    ) {
        let route = route.into();
        self.answer_with(
            (Some(route.floor()), || route.settle()),
            caller,
            request,
            reserve,
            channel,
            now,
        );
    }

    fn answer_with(
        &mut self,
        (floor, settle): (
            Option<Floor>,
            impl FnOnce() -> Settled<Arc<MailboxV1Service>> + Send + 'static,
        ),
        caller: &Caller,
        request: Request,
        reserve: Option<Reserve>,
        channel: C,
        now: Instant,
    ) {
        let class = JobClass::of(&request);
        // On the loop, before any task exists: a flood costs no task, no thread
        // and no memory beyond this request. The rate of the prefix comes first,
        // so a `Register` over it takes no slot and no signature check.
        if class == JobClass::Register && !self.register_limiter.admit(caller.source, now) {
            self.drops.register_over_rate();
            return;
        }
        let Some(slot) = self.slots.try_take_for(&request) else {
            self.drops.class_full();
            return;
        };
        // After the slot and before the task: no room for the answer is an
        // answer, and it costs the request nothing more than this check.
        let Some(hold) = self.responses.try_reserve(caller.source, &request) else {
            self.drops.over_budget();
            if floor.is_some() {
                drop(slot);
                self.refuse_later(channel, ErrorCode::Internal, now);
            } else {
                self.queue(Finished::refused(channel, slot));
            }
            return;
        };
        let caller = *caller;
        self.spawn_answer((slot, hold), floor, now.into(), channel, move || {
            // The read reserve goes with the request, when the job is done with it.
            let _reserve = reserve;
            match settle() {
                Settled::Answers(service, floor) => {
                    (service.handle(caller.peers(), &request), floor)
                }
                Settled::Unread(floor) => (Response::Error(ErrorCode::Internal), Some(floor)),
            }
        });
    }

    /// Runs `job` on the blocking pool and queues its answer, with the slot and the
    /// reserve of the answer in `held` and with `channel`, for the loop. The slot goes with the
    /// answer, not before it. An answer that waits for a floor, counted from the
    /// `arrival` of its request, gives both back first (ADR 0038 section 2.3); `floor` is
    /// the one of a job that panics.
    fn spawn_answer(
        &self,
        held: (JobSlot, ResponseHold),
        floor: Option<Floor>,
        arrival: tokio::time::Instant,
        channel: C,
        job: impl FnOnce() -> (Response, Option<Floor>) + Send + 'static,
    ) {
        let finished = self.finished_sender.clone();
        tokio::spawn(async move {
            let (response, floor) = run_blocking(job, floor).await;
            let leaves_at = floor.and_then(|floor| floor.leaves_at(arrival, answered(&response)));
            let answer = match leaves_at {
                None => Finished::held(channel, response, held.0, held.1),
                Some(moment) => {
                    drop(held);
                    tokio::time::sleep_until(moment).await;
                    Finished::waited(channel, response)
                }
            };
            // The loop owns the receiver; it is gone only when the node stops.
            let _ = finished.send(answer);
        });
    }

    /// Runs `job` as the answer of a request that waits for no floor.
    #[cfg(test)]
    fn spawn(
        &self,
        slot: JobSlot,
        hold: ResponseHold,
        channel: C,
        job: impl FnOnce() -> Response + Send + 'static,
    ) {
        let now = tokio::time::Instant::now();
        self.spawn_answer((slot, hold), None, now, channel, || (job(), None));
    }

    /// Refuses a request that no job ran for, on a connection that named a network
    /// and at the floor of its refusals (ADR 0038 section 2.3). The request arrived
    /// at `now`.
    pub(super) fn refuse_later(&self, channel: C, code: ErrorCode, now: Instant) {
        let finished = self.finished_sender.clone();
        let moment = refusal_leaves_at(tokio::time::Instant::from_std(now));
        tokio::spawn(async move {
            tokio::time::sleep_until(moment).await;
            // The loop owns the receiver; it is gone only when the node stops.
            let _ = finished.send(Finished::waited(channel, Response::Error(code)));
        });
    }

    /// [`Self::start`] for a request that holds no read reserve: the tests of
    /// the classes, which have no codec.
    #[cfg(test)]
    pub(super) fn start_unreserved(
        &mut self,
        caller: &Caller,
        request: Request,
        channel: C,
        now: Instant,
    ) {
        self.start(caller, request, None, channel, now);
    }

    /// Counts one request refused by the read budget, which the codec turned
    /// into [`NodeRequest::OverBudget`](pigeon_net::mailbox_v1::NodeRequest).
    pub(super) fn read_over_budget(&mut self) {
        self.drops.over_budget();
    }

    /// Queues an answer for the loop.
    fn queue(&self, finished: Finished<C>) {
        // The loop owns the receiver; it is gone only when the node stops.
        let _ = self.finished_sender.send(finished);
    }

    /// The next answer that is ready. Never ends: this struct keeps a sender.
    pub(super) async fn next_finished(&mut self) -> Option<Finished<C>> {
        self.finished.recv().await
    }

    /// Drops the `Register` buckets that are full again (once a minute).
    pub(super) fn sweep(&mut self, now: Instant) {
        self.register_limiter.sweep(now);
    }

    /// Writes the summary line of what was dropped, if anything, and starts the
    /// counts again.
    pub(super) fn flush_summary(&mut self) {
        self.drops.flush();
    }
}

/// Whether `response` gives the requester what it asked for.
const fn answered(response: &Response) -> Answered {
    Answered::when(!matches!(response, Response::Error(_)))
}

/// Runs `job` on the blocking pool. A job that panics (a store that broke an
/// invariant) is answered `INTERNAL`, at `floor`, instead of leaving the stream
/// unanswered.
async fn run_blocking(
    job: impl FnOnce() -> (Response, Option<Floor>) + Send + 'static,
    floor: Option<Floor>,
) -> (Response, Option<Floor>) {
    tokio::task::spawn_blocking(job).await.unwrap_or_else(|_| {
        tracing::error!("a mailbox request panicked");
        (Response::Error(ErrorCode::Internal), floor)
    })
}

#[cfg(test)]
use crate::networks::Route;

#[cfg(test)]
mod granted_tests;
#[cfg(test)]
mod tests;
