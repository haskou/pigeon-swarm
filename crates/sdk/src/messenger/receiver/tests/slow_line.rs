// SPDX-License-Identifier: AGPL-3.0-only
//! A slow line between a receiver and its class N connections. A request is answered some time
//! after it was sent, or never, and one that a call left out goes on, as on the real connection.
//! The time of the paused tokio clock passes on the clocks of the profile too.

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use pigeon_crypto::{
    clock::{Timer as _, TimerSleep},
    identity_records::device_list::RemoteDevice,
    local_protection::MonotonicClock as _,
};
use pigeon_platform::{clock::ManualClock, monotonic::ManualMonotonicClock, timer::TokioTimer};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse},
    mailbox_v1::IntroBlobNames,
};

use super::{
    super::Receiver,
    doubles::{NamedConnection, OwnConnection},
};
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    linking::InboxOutcome,
    port::{
        DirectoryNode, IntroNode, IntroSigner, NoticeEvent, NotifyError, OwnIntroQueue,
        OwnMailboxNode, SendPermit, ViaClient,
    },
    profile::environment::ProfileEnvironment,
    test_support::read_limit::ReadLimit,
};

/// The window in which the application reads, and the pause of the application between two.
pub(super) const WINDOW: Duration = Duration::from_secs(2);
const PAUSE: Duration = Duration::from_secs(1);
/// How long a request waits for its answer.
const REQUEST: Duration = Duration::from_secs(30);

/// The clocks of a profile, which move with the paused tokio clock.
#[derive(Clone)]
pub(super) struct Time {
    pub(super) wall: ManualClock,
    pub(super) monotonic: ManualMonotonicClock,
}

impl Time {
    pub(super) fn from(wall: ManualClock) -> Self {
        Self {
            wall,
            monotonic: ManualMonotonicClock::stopped(),
        }
    }

    pub(super) fn environment(&self) -> ProfileEnvironment {
        ProfileEnvironment::for_open()
            .with_wall_clock(self.wall.wall_clock())
            .with_linking_clocks(
                Arc::new(self.wall.clone()),
                Arc::new(self.monotonic.clone()),
            )
    }

    /// `work`, while the time that it waits passes on every clock.
    pub(super) async fn during<T>(&self, work: impl Future<Output = T>) -> T {
        const TICK: Duration = Duration::from_millis(100);
        let mut work = pin!(work);
        loop {
            tokio::select! {
                biased;
                done = &mut work => return done,
                () = TokioTimer.sleep(TICK) => {
                    self.wall.advance(TICK);
                    self.monotonic.advance(TICK);
                }
            }
        }
    }

    /// `time` passes tick by tick while nobody polls, so the limit of a poll does not run. A day of
    /// ticks takes some real seconds.
    pub(super) async fn passes(&self, time: Duration) {
        let limit = ReadLimit::default();
        let restarts = async {
            loop {
                TokioTimer.sleep(Duration::from_hours(1)).await;
                limit.restart();
            }
        };
        self.during(async {
            tokio::select! {
                biased;
                () = TokioTimer.sleep(time) => {}
                () = restarts => {}
            }
        })
        .await;
    }

    /// `time` passes while nobody calls, to the nanosecond on every clock.
    pub(super) async fn passes_at_once(&self, time: Duration) {
        TokioTimer.sleep(time).await;
        self.wall.advance(time);
        self.monotonic.advance(time);
    }

    /// Returns when the monotonic clock is at `end` or later.
    pub(super) async fn monotonic_is(&self, end: Duration) {
        while self.monotonic.now() < end {
            TokioTimer.sleep(Duration::from_millis(100)).await;
        }
    }

    /// Up to `windows` windows of the application, until one hands out a message.
    pub(super) async fn read<N: OwnMailboxNode, I: IntroNode>(
        &self,
        receiver: &mut Receiver<'_, N, I>,
        windows: usize,
    ) -> Option<InboxOutcome> {
        self.during(async {
            for _ in 0..windows {
                match receiver.receive(WINDOW, PAUSE).await {
                    Ok(outcome) => return Some(outcome),
                    Err(SdkError::NothingReceived | SdkError::Transport(_)) => {}
                    Err(error) => panic!("the read failed: {error}"),
                }
                TokioTimer.sleep(PAUSE).await;
            }
            None
        })
        .await
    }
}

struct LineState<R> {
    /// How long after its sending a request is answered; `None` for never.
    answers_after: Option<Duration>,
    /// The answer of the node is a refusal.
    refuses: bool,
    /// Every request that was sent, in order.
    sent: Vec<R>,
}

/// One slow connection, shared by the test: what was sent on it, and how slow it is.
pub(super) struct Line<R>(Arc<Mutex<LineState<R>>>);

impl<R> Clone for Line<R> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<R> Line<R> {
    pub(super) fn answering_after(time: Duration) -> Self {
        Self(Arc::new(Mutex::new(LineState {
            answers_after: Some(time),
            refuses: false,
            sent: Vec::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, LineState<R>> {
        self.0.lock().unwrap()
    }

    /// `request` is sent now.
    fn send(&self, request: R) -> OnItsWay {
        let mut state = self.state();
        state.sent.push(request);
        let after = state.answers_after.filter(|after| *after < REQUEST);
        OnItsWay {
            wait: TokioTimer.sleep(after.unwrap_or(REQUEST)),
            is_answered: after.is_some(),
        }
    }

    pub(super) fn set(&self, answers_after: Option<Duration>) {
        self.state().answers_after = answers_after;
    }

    /// From now on the answer of the node to a delivery is a refusal.
    pub(super) fn refuse(&self) {
        self.state().refuses = true;
    }

    pub(super) fn sent(&self) -> usize {
        self.state().sent.len()
    }

    /// How many of the requests `counts` takes.
    pub(super) fn sent_of(&self, counts: impl Fn(&R) -> bool) -> usize {
        self.state().sent.iter().filter(|sent| counts(sent)).count()
    }
}

/// A request that was sent.
struct OnItsWay {
    wait: TimerSleep,
    is_answered: bool,
}

impl OnItsWay {
    /// Returns when the request is answered, or has waited too long.
    async fn answer(&mut self) -> Result<(), TransportError> {
        (&mut self.wait).await;
        self.is_answered
            .then_some(())
            .ok_or(TransportError::TimedOut)
    }
}

type Answered = Result<DirectoryResponse, TransportError>;

/// `inner` behind a slow line. The node answers with what it held when the request was sent.
pub(super) struct SlowDirectory<D> {
    inner: D,
    line: Line<DirectoryRequest>,
    out: Option<(DirectoryRequest, OnItsWay, Answered)>,
}

impl<D> SlowDirectory<D> {
    pub(super) const fn new(inner: D, line: Line<DirectoryRequest>) -> Self {
        Self {
            inner,
            line,
            out: None,
        }
    }
}

impl<D: DirectoryNode> DirectoryNode for SlowDirectory<D> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(&mut self, request: DirectoryRequest, via: &ViaClient) -> Answered {
        self.out = None;
        self.request_on(request, via).await
    }

    async fn request_on(&mut self, request: DirectoryRequest, via: &ViaClient) -> Answered {
        self.out.take_if(|(out, ..)| *out != request);
        let (_, on_its_way, _) = match &mut self.out {
            Some(out) => out,
            empty => {
                let on_its_way = self.line.send(request.clone());
                let answer = self.inner.request(request.clone(), via).await;
                empty.insert((request, on_its_way, answer))
            }
        };
        let ended = on_its_way.answer().await;
        let (_, _, answer) = self.out.take().expect("the request is out");
        ended.and(answer)
    }

    fn forget_request(&mut self) {
        self.out = None;
    }
}

/// What the queue connection sent for an answer: the request for a ticket, then the blob.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Sent {
    Ticket,
    Blob(Vec<u8>),
}

/// The class N connection of the intro queue, with the delivery of an answer behind a slow line.
pub(super) struct SlowQueue {
    pub(super) named: NamedConnection,
    line: Line<Sent>,
    /// The blob that is delivered, and the step of it that is on its way.
    out: Option<(Vec<u8>, Sent, OnItsWay)>,
}

impl SlowQueue {
    pub(super) const fn new(named: NamedConnection, line: Line<Sent>) -> Self {
        Self {
            named,
            line,
            out: None,
        }
    }

    fn send(&mut self, blob: Vec<u8>, step: Sent) {
        let on_its_way = self.line.send(step.clone());
        self.out = Some((blob, step, on_its_way));
    }
}

impl IntroNode for SlowQueue {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.out = None;
        self.send_intro_on(device, blob, permit).await
    }

    async fn send_intro_on(
        &mut self,
        _device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        if self.out.as_ref().is_none_or(|(out, ..)| *out != blob) {
            self.send(blob.clone(), Sent::Ticket);
        }
        while let Some((_, step, on_its_way)) = &mut self.out {
            let ended = on_its_way.answer().await;
            let step = step.clone();
            self.out = None;
            ended?;
            if self.line.state().refuses {
                return Err(IntroSendError::TicketRefused);
            }
            if step == Sent::Ticket {
                self.send(blob.clone(), Sent::Blob(blob.clone()));
            }
        }
        Ok(())
    }

    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.named.read_own_intro(own, signer)
    }

    fn read_own_intro_on(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.named.read_own_intro_on(own, signer)
    }

    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        assert!(self.out.is_none(), "one place for a delivery and a confirm");
        self.named.confirm_own_intro(own, names, signer)
    }

    fn subscribe_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), NotifyError>> + Send {
        self.named.subscribe_intro(own, signer)
    }

    fn next_intro_notice(&mut self) -> impl Future<Output = NoticeEvent> + Send {
        self.named.next_intro_notice()
    }
}

/// The receiver of these tests.
pub(super) type SlowReceiver<'p> = Receiver<'p, OwnConnection, SlowQueue>;
