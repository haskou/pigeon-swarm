// SPDX-License-Identifier: AGPL-3.0-only
//! The stand-ins of the receiver tests: a node that keeps a mailbox queue and an
//! intro queue, serves the first page of each (64 blobs, as the real node does),
//! deletes only what a confirm names and records every confirm with the class
//! of the connection it came on; and a normal handler that follows a script per
//! blob.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::{
    collections::{HashMap, VecDeque},
    future::{Future, ready},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::sync::Notify;

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::{
    account::AccountId,
    clock::{Clock, Timer as _},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::BlobDigest,
};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests, limits::MAX_GET_BLOBS},
};
use zeroize::Zeroizing;

use crate::{
    error::TransportError,
    linking::InboxOutcome,
    mailbox_vault::MailboxVault as _,
    messenger::{Opens, ProfileOpens, Receiver, receiver::cursor::Digest},
    port::{
        IntroNode, IntroSigner, NoticeEvent, NotifyError, OwnIntroQueue, OwnMailboxNode, SendPermit,
    },
    profile::{
        ReceiveError, Received, Replies,
        devices::{grants::gate::Held, own_observation::tests::Scene},
    },
    test_support::read_limit::ReadLimit,
};

/// The digest a node derives for `blob` (spec section 4.5.9). It is not the
/// function of the receiver: a test that used that one would agree with a
/// receiver that names the wrong bytes.
pub(super) fn digest_of(blob: &[u8]) -> Digest {
    *BlobDigest::of(blob).as_bytes()
}

/// The class of the connection a confirm came on (ADR 0021 section 2.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    /// Class U: the own mailbox.
    Own,
    /// Class N: the intro queue.
    Named,
}

/// One confirm the node was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Confirm {
    /// The class of the connection.
    pub(super) class: Class,
    /// The time the own mailbox signed; `None` for the intro queue, which signs
    /// a challenge.
    pub(super) time_ms: Option<u64>,
    /// The digests named, in the order the request carried them.
    pub(super) digests: Vec<Digest>,
}

/// The time of a test on the paused clock of tokio, read through the timer port only: a task
/// that sleeps one millisecond and counts it. With the paused clock each sleep ends at its
/// instant, so the count is the elapsed time in milliseconds, give or take the one the task that
/// reads it at the same instant sees before the count moves.
#[derive(Clone, Default)]
pub(super) struct Stopwatch(Arc<AtomicU64>);

impl Stopwatch {
    /// How long the count takes to move.
    const TICK: Duration = Duration::from_millis(1);

    /// Starts counting from zero. The task ends with the runtime of the test.
    pub(super) fn start() -> Self {
        let stopwatch = Self::default();
        let ticks = Arc::clone(&stopwatch.0);
        tokio::spawn(async move {
            loop {
                TokioTimer.sleep(Self::TICK).await;
                ticks.fetch_add(1, Ordering::Relaxed);
            }
        });
        stopwatch
    }

    /// The time since [`Stopwatch::start`], a whole number of milliseconds.
    pub(super) fn read(&self) -> Duration {
        Self::TICK * u32::try_from(self.0.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
    }
}

/// What the notify stream of one source does in a test: the outcomes of its next subscribes (one
/// each; a connection with none left serves no stream), and the frame that waits to be read.
#[derive(Default)]
struct StreamScript {
    outcomes: VecDeque<Result<(), NotifyError>>,
    /// How many of the next subscribes never answer (a node that holds back its nonce or status).
    stalls: usize,
    /// When each subscribe was asked for.
    subscribed_at: Vec<Duration>,
    /// The frame the receiver has not read: notices are one, an end wins over a notice.
    frame: Option<NoticeEvent>,
}

impl StreamScript {
    fn frame(&mut self, event: NoticeEvent) {
        self.frame = match (self.frame, event) {
            (Some(NoticeEvent::Ended), _) | (_, NoticeEvent::Ended) => Some(NoticeEvent::Ended),
            (_, NoticeEvent::Notice) => Some(NoticeEvent::Notice),
        };
    }
}

#[derive(Default)]
struct NodeState {
    /// Ends the test when a poll never answers.
    limit: ReadLimit,
    mailbox_stream: StreamScript,
    intro_stream: StreamScript,
    /// Woken by every frame of a stream.
    frames: Arc<Notify>,
    /// When each read of a source was asked for.
    reads: Vec<(BlobSource, Duration)>,
    /// The time of the test, for the stamps of the two lists above.
    stopwatch: Stopwatch,
    mailbox: Vec<Vec<u8>>,
    intro: Vec<Vec<u8>>,
    /// Serve more than one page (a node that is not the real one).
    serves_everything: bool,
    confirms: Vec<Confirm>,
    /// The answers of the next confirms, one each; `Ok` once they are used up.
    answers: VecDeque<Result<(), TransportError>>,
    /// The sources whose reads fail (a node that does not answer on that connection).
    unreadable: Vec<BlobSource>,
    /// The sources whose reads wait for ever (a node that holds its answers back).
    silent: Vec<BlobSource>,
    /// The reads that were asked for and that no call took to their end.
    out: Vec<BlobSource>,
    /// The page that a silent node gave to the read of a source that is out, until a call takes it.
    given: Vec<(BlobSource, Vec<Vec<u8>>)>,
    /// Woken when a read that is out may have its answer.
    answered: Arc<Notify>,
    /// The sources whose confirms wait. Each goes on when it is asked for again with the same names.
    silent_confirms: Vec<BlobSource>,
    /// The confirm of each source that was asked for and that no call took to its end, by its names.
    confirms_out: Vec<(BlobSource, Vec<Digest>)>,
    /// The confirms that were asked for; one that goes on is not a new one.
    confirms_asked: Vec<BlobSource>,
    /// Runs once, when the next read of the intro queue arrives.
    before_intro_read: Option<Box<dyn FnOnce() + Send>>,
}

/// The most reads or subscribes of one source that a test lets the receiver make. The tests run on
/// a paused clock, where a receiver that stops waiting (a mutant of its wait) asks again at once
/// and for ever, because no clock moves: this turns that spin into a failing assert.
const MOST_CALLS: usize = 10_000;

/// The node of a test, shared by its two connections and the test.
#[derive(Clone, Default)]
pub(super) struct Node(Arc<Mutex<NodeState>>);

impl Node {
    fn state(&self) -> MutexGuard<'_, NodeState> {
        self.0.lock().unwrap()
    }

    /// A node that stamps its reads and subscribes with the time of the test. It runs a
    /// [`Stopwatch`], so it needs the paused clock of a `start_paused` test.
    pub(super) fn timed() -> Self {
        let node = Self::default();
        node.state().stopwatch = Stopwatch::start();
        node
    }

    fn now(&self) -> Duration {
        self.state().stopwatch.read()
    }

    /// A read arrived, here or at the double of a test that has this node inside: the time that a
    /// poll may take begins again.
    pub(super) fn was_asked(&self) {
        self.state().limit.restart();
    }

    /// Appends `blob` to the queue of `source`.
    pub(super) fn put(&self, source: BlobSource, blob: Vec<u8>) {
        self.queue(source, |queue| queue.push(blob));
    }

    /// The node drops the oldest blob of `source` (expiry, or the confirm of
    /// another reader).
    pub(super) fn drop_oldest(&self, source: BlobSource) {
        self.queue(source, |queue| {
            queue.remove(0);
        });
    }

    /// The blobs `source` holds now.
    pub(super) fn held(&self, source: BlobSource) -> Vec<Vec<u8>> {
        self.queue(source, |queue| queue.clone())
    }

    /// The confirms the node was asked for, in order.
    pub(super) fn confirms(&self) -> Vec<Confirm> {
        self.state().confirms.clone()
    }

    /// The next confirm is answered with `answer` instead of being applied.
    pub(super) fn answer_next_confirm(&self, answer: Result<(), TransportError>) {
        self.state().answers.push_back(answer);
    }

    /// The reads of `source` fail while `failing` is set.
    pub(super) fn fail_reads(&self, source: BlobSource, failing: bool) {
        let mut state = self.state();
        let unreadable = &mut state.unreadable;
        unreadable.retain(|failed| *failed != source);
        if failing {
            unreadable.push(source);
        }
    }

    /// The reads of both sources wait for ever from now on.
    pub(super) fn hold_reads(&self) {
        self.silence(BlobSource::Mailbox, true);
        self.silence(BlobSource::IntroQueue, true);
    }

    /// The reads of `source` wait for ever while `silent` is set.
    pub(super) fn silence(&self, source: BlobSource, silent: bool) {
        let mut state = self.state();
        state.silent.retain(|held| *held != source);
        if silent {
            state.silent.push(source);
        }
        state.answered.notify_waiters();
    }

    /// The silent node answers the read of `source` that is out, with the page it has now. The
    /// answer waits for the call that goes on with this read, and a read asked anew does not get
    /// it.
    pub(super) fn answer_the_read_that_is_out(&self, source: BlobSource) {
        let page = self.read(source);
        let mut state = self.state();
        assert!(state.out.contains(&source), "no read of {source:?} is out");
        state.given.push((source, page));
        state.answered.notify_waiters();
    }

    /// Whether a read of `source` was asked for and no call has its answer.
    pub(super) fn is_out(&self, source: BlobSource) -> bool {
        self.state().out.contains(&source)
    }

    /// The confirms of `source` wait while `held` is set, and nothing is applied. One that a call
    /// left out is applied when a later call names the same blobs.
    pub(super) fn hold_confirms(&self, source: BlobSource, held: bool) {
        let mut state = self.state();
        state.silent_confirms.retain(|silent| *silent != source);
        if held {
            state.silent_confirms.push(source);
        }
        state.answered.notify_waiters();
    }

    /// How many confirms of `source` were asked for; one that goes on is not a new one.
    pub(super) fn confirms_asked(&self, source: BlobSource) -> usize {
        let state = self.state();
        let asked = state.confirms_asked.iter();
        asked.filter(|asked| **asked == source).count()
    }

    /// The confirm of `source`, whose request is new unless one with the same names is out.
    async fn confirmed(&self, source: BlobSource, confirm: Confirm) -> Result<(), TransportError> {
        {
            let mut state = self.state();
            let named = (source, confirm.digests.clone());
            if !state.confirms_out.contains(&named) {
                state.confirms_asked.push(source);
                state.confirms_out.retain(|(of, _)| *of != source);
                state.confirms_out.push(named);
            }
        }
        self.wait_while(|state| state.silent_confirms.contains(&source))
            .await;
        self.state().confirms_out.retain(|(of, _)| *of != source);
        self.apply(source, &confirm)
    }

    /// Returns when `waits` no longer holds.
    async fn wait_while(&self, waits: impl Fn(&NodeState) -> bool) {
        let answered = Arc::clone(&self.state().answered);
        loop {
            let woken = answered.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if !waits(&self.state()) {
                return;
            }
            woken.await;
        }
    }

    /// `hook` runs when the next read of the intro queue arrives, before its answer.
    pub(super) fn before_next_intro_read(&self, hook: impl FnOnce() + Send + 'static) {
        self.state().before_intro_read = Some(Box::new(hook));
    }

    /// The answer of the node to a read of `source`, which is a new request unless `goes_on` finds
    /// one that an earlier call left out.
    async fn answered_read(
        &self,
        source: BlobSource,
        goes_on: bool,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.was_asked();
        if !(goes_on && self.is_out(source)) {
            self.ask_anew(source);
        }
        self.wait_while(|state| {
            state.silent.contains(&source) && !state.given.iter().any(|(of, _)| *of == source)
        })
        .await;
        let given = {
            let mut state = self.state();
            state.out.retain(|out| *out != source);
            let at = state.given.iter().position(|(of, _)| *of == source);
            at.map(|at| state.given.remove(at).1)
        };
        if let Some(page) = given {
            return Ok(page);
        }
        if self.state().unreadable.contains(&source) {
            Err(TransportError::TimedOut)
        } else {
            Ok(self.read(source))
        }
    }

    /// A new read of `source`: the one that was out is dropped with its answer.
    fn ask_anew(&self, source: BlobSource) {
        if source == BlobSource::IntroQueue {
            let hook = self.state().before_intro_read.take();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.stamp_read(source);
        let mut state = self.state();
        state.given.retain(|(of, _)| *of != source);
        state.out.retain(|out| *out != source);
        state.out.push(source);
    }

    /// The node serves the whole queue, not the first 64 blobs.
    pub(super) fn serve_everything(&self) {
        self.state().serves_everything = true;
    }

    /// The next subscribes of `source` end with `outcomes`, one each; after them the connection
    /// serves no stream.
    pub(super) fn script_subscribes(
        &self,
        source: BlobSource,
        outcomes: &[Result<(), NotifyError>],
    ) {
        self.stream(source, |stream| {
            stream.outcomes.extend(outcomes.iter().cloned());
        });
    }

    /// The next `count` subscribes of `source` never complete, as against a node that holds back
    /// its nonce or its status; the later ones follow the script.
    pub(super) fn stall_subscribes(&self, source: BlobSource, count: usize) {
        self.stream(source, |stream| stream.stalls = count);
    }

    /// When each subscribe of `source` was asked for.
    pub(super) fn subscribed_at(&self, source: BlobSource) -> Vec<Duration> {
        self.stream(source, |stream| stream.subscribed_at.clone())
    }

    /// The node writes a notice on the stream of `source`.
    pub(super) fn notice(&self, source: BlobSource) {
        self.frame(source, NoticeEvent::Notice);
    }

    /// The stream of `source` ends.
    pub(super) fn end_stream(&self, source: BlobSource) {
        self.frame(source, NoticeEvent::Ended);
    }

    /// When each read of either source was asked for, in order.
    pub(super) fn reads(&self) -> Vec<(BlobSource, Duration)> {
        self.state().reads.clone()
    }

    /// When the reads of `source` were asked for, in order.
    pub(super) fn reads_of(&self, source: BlobSource) -> Vec<Duration> {
        self.reads()
            .into_iter()
            .filter(|(read, _)| *read == source)
            .map(|(_, at)| at)
            .collect()
    }

    fn frame(&self, source: BlobSource, event: NoticeEvent) {
        self.stream(source, |stream| stream.frame(event));
        let frames = Arc::clone(&self.state().frames);
        frames.notify_waiters();
    }

    fn stream<T>(&self, source: BlobSource, use_stream: impl FnOnce(&mut StreamScript) -> T) -> T {
        let mut state = self.state();
        match source {
            BlobSource::Mailbox => use_stream(&mut state.mailbox_stream),
            BlobSource::IntroQueue => use_stream(&mut state.intro_stream),
        }
    }

    /// The outcome of the next subscribe of `source`; `None` for one that never answers.
    fn subscribe(&self, source: BlobSource) -> Option<Result<(), NotifyError>> {
        let at = self.now();
        self.stream(source, |stream| {
            stream.subscribed_at.push(at);
            assert!(
                stream.subscribed_at.len() < MOST_CALLS,
                "the receiver subscribes without a wait"
            );
            if stream.stalls > 0 {
                stream.stalls -= 1;
                return None;
            }
            Some(
                stream
                    .outcomes
                    .pop_front()
                    .unwrap_or(Err(NotifyError::Unsupported)),
            )
        })
    }

    /// The subscribe of `source`, which waits for ever when the script stalls it.
    async fn subscribed(&self, source: BlobSource) -> Result<(), NotifyError> {
        match self.subscribe(source) {
            Some(outcome) => outcome,
            None => std::future::pending().await,
        }
    }

    /// The frame of `source` the receiver has not read, waiting for one.
    async fn next_frame(&self, source: BlobSource) -> NoticeEvent {
        let frames = Arc::clone(&self.state().frames);
        loop {
            let woken = frames.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if let Some(event) = self.stream(source, |stream| stream.frame.take()) {
                return event;
            }
            woken.await;
        }
    }

    fn queue<T>(&self, source: BlobSource, use_queue: impl FnOnce(&mut Vec<Vec<u8>>) -> T) -> T {
        let mut state = self.state();
        match source {
            BlobSource::Mailbox => use_queue(&mut state.mailbox),
            BlobSource::IntroQueue => use_queue(&mut state.intro),
        }
    }

    /// Records that `source` is asked for now, whatever the answer will be.
    fn stamp_read(&self, source: BlobSource) {
        let at = self.now();
        let mut state = self.state();
        state.reads.push((source, at));
        assert!(
            state.reads.len() < MOST_CALLS,
            "the receiver reads without a wait"
        );
    }

    fn read(&self, source: BlobSource) -> Vec<Vec<u8>> {
        let everything = self.state().serves_everything;
        self.queue(source, |queue| {
            let page = if everything {
                queue.len()
            } else {
                MAX_GET_BLOBS
            };
            queue.iter().take(page).cloned().collect()
        })
    }

    fn apply(&self, source: BlobSource, confirm: &Confirm) -> Result<(), TransportError> {
        let answer = {
            let mut state = self.state();
            state.confirms.push(confirm.clone());
            state.answers.pop_front().unwrap_or(Ok(()))
        };
        answer?;
        self.queue(source, |queue| {
            queue.retain(|blob| !confirm.digests.contains(&digest_of(blob)));
        });
        Ok(())
    }
}

/// The class U connection of a [`Node`].
pub(super) struct OwnConnection(pub(super) Node);

impl OwnMailboxNode for OwnConnection {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }

    /// The node of `test_profile_net::address(1)`.
    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(crate::test_network::fixed_peer_id(1).to_bytes())
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        let node = self.0.clone();
        async move { node.answered_read(BlobSource::Mailbox, false).await }
    }

    fn fetch_on(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        let node = self.0.clone();
        async move { node.answered_read(BlobSource::Mailbox, true).await }
    }

    fn subscribe_mailbox(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<(), NotifyError>> + Send {
        let node = self.0.clone();
        async move { node.subscribed(BlobSource::Mailbox).await }
    }

    fn next_mailbox_notice(&mut self) -> impl Future<Output = NoticeEvent> + Send {
        let node = self.0.clone();
        async move { node.next_frame(BlobSource::Mailbox).await }
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let confirm = Confirm {
            class: Class::Own,
            time_ms: Some(confirm_ts_ms),
            digests: digests
                .as_slice()
                .iter()
                .map(|digest| *digest.as_bytes())
                .collect(),
        };
        let node = self.0.clone();
        async move { node.confirmed(BlobSource::Mailbox, confirm).await }
    }
}

/// The class N connection of a [`Node`].
pub(super) struct NamedConnection(pub(super) Node);

impl IntroNode for NamedConnection {
    fn send_intro(
        &mut self,
        _device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), crate::error::IntroSendError>> + Send {
        ready(Err(crate::error::IntroSendError::TicketRefused))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        let node = self.0.clone();
        async move { node.answered_read(BlobSource::IntroQueue, false).await }
    }

    fn read_own_intro_on(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        let node = self.0.clone();
        async move { node.answered_read(BlobSource::IntroQueue, true).await }
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let confirm = Confirm {
            class: Class::Named,
            time_ms: None,
            digests: names
                .as_slice()
                .iter()
                .map(|name| *name.as_bytes())
                .collect(),
        };
        let node = self.0.clone();
        async move { node.confirmed(BlobSource::IntroQueue, confirm).await }
    }

    fn subscribe_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), NotifyError>> + Send {
        let node = self.0.clone();
        async move { node.subscribed(BlobSource::IntroQueue).await }
    }

    fn next_intro_notice(&mut self) -> impl Future<Output = NoticeEvent> + Send {
        let node = self.0.clone();
        async move { node.next_frame(BlobSource::IntroQueue).await }
    }
}

/// What the scripted handler does with a blob.
#[derive(Clone, Copy)]
pub(super) enum Step {
    /// Opens it: the text is the blob itself, no sender confirmed.
    Opens,
    /// Opens it as a control message.
    Control,
    /// Refuses it with the error this builds.
    Refuses(fn() -> ReceiveError),
}

#[derive(Default)]
struct Script {
    steps: HashMap<Vec<u8>, VecDeque<Step>>,
    seen: Vec<Vec<u8>>,
    /// The grant the handler hands out with the open of a blob, once.
    holds: HashMap<Vec<u8>, Held>,
    /// What the last open held, until taken.
    taken: Option<Held>,
    /// The account a refusal with `ContactListDue` names, per blob.
    dues: HashMap<Vec<u8>, AccountId>,
    /// The account the last open asked the list of, until taken.
    due: Option<AccountId>,
}

/// A normal handler that follows a script per blob: each call takes the next
/// step of that blob, and a blob with no step left (or none) opens. It records
/// every blob it is given, so a test sees which blobs were opened again.
#[derive(Clone, Default)]
pub(super) struct ScriptedOpens(Arc<Mutex<Script>>);

impl ScriptedOpens {
    /// The steps `blob` goes through, one per time the handler is given it.
    pub(super) fn script(&self, blob: &[u8], steps: &[Step]) {
        self.0
            .lock()
            .unwrap()
            .steps
            .insert(blob.to_vec(), steps.iter().copied().collect());
    }

    /// The open of `blob` that succeeds holds `held` for the receiver, once.
    pub(super) fn holds(&self, blob: &[u8], held: Held) {
        self.0.lock().unwrap().holds.insert(blob.to_vec(), held);
    }

    /// The refusal of `blob` with [`ReceiveError::ContactListDue`] names `account`, as the real
    /// inbox does for the device it authenticated.
    pub(super) fn due_for(&self, blob: &[u8], account: AccountId) {
        self.0.lock().unwrap().dues.insert(blob.to_vec(), account);
    }

    /// How many times the handler was given `blob`.
    pub(super) fn times_given(&self, blob: &[u8]) -> usize {
        self.0
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(|seen| seen.as_slice() == blob)
            .count()
    }
}

impl Opens for ScriptedOpens {
    fn open(
        &mut self,
        _account: &Account,
        blob: &[u8],
        _source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        let mut script = self.0.lock().unwrap();
        script.seen.push(blob.to_vec());
        script.taken = None;
        let step = script
            .steps
            .get_mut(blob)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Step::Opens);
        let opened = match step {
            Step::Opens => Ok(Received::Unconfirmed(Zeroizing::new(blob.to_vec()))),
            Step::Control => Ok(Received::Control),
            Step::Refuses(error) => Err(error()),
        };
        if opened.is_ok() {
            script.taken = script.holds.remove(blob);
        }
        script.due = match &opened {
            Err(ReceiveError::ContactListDue) => script.dues.get(blob).copied(),
            _ => None,
        };
        opened
    }

    fn take_replies(&mut self) -> Replies {
        let mut script = self.0.lock().unwrap();
        Replies {
            held: script.taken.take(),
            list_due: script.due.take(),
            ..Replies::default()
        }
    }
}

/// The text of an outcome that [`Step::Opens`] made.
pub(super) fn text_of(outcome: Option<InboxOutcome>) -> Vec<u8> {
    match outcome {
        Some(InboxOutcome::UnconfirmedMessage(text)) => text.to_vec(),
        _ => panic!("the poll returned no unconfirmed message"),
    }
}

/// A profile of a real account on disk, with its mailbox.
pub(super) struct Fixture {
    pub(super) scene: Scene,
    network: NetworkId,
}

impl Fixture {
    /// A profile that holds the baseline of its own records, with a mailbox in
    /// the public network.
    pub(super) fn new() -> Self {
        let scene = Scene::new();
        scene.baseline();
        Self::over(scene)
    }

    /// A profile with no baseline yet: [`Scene::remove_this_device`] makes one.
    pub(super) fn unbaselined() -> Self {
        Self::over(Scene::new())
    }

    fn over(scene: Scene) -> Self {
        let network = NetworkId::new(b"public".to_vec()).unwrap();
        scene
            .profile
            .create(&SdkNetworkId::from_proto(network.clone()), &SystemClock)
            .unwrap();
        Self { scene, network }
    }

    /// A receiver over `node`, whose blobs go to the real inbox of the profile.
    pub(super) fn receiver(&self, node: &Node) -> Receiver<'_, OwnConnection, NamedConnection> {
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let opens = Box::new(ProfileOpens::new(self.scene.profile.inbox(clock)));
        self.receiver_opening(node, opens)
    }

    /// A receiver over `node`, whose blobs go to `opens`. Opening a receiver
    /// again over the same profile is the restart of the application: nothing of
    /// the first one is remembered.
    pub(super) fn receiver_opening<'p>(
        &'p self,
        node: &Node,
        opens: Box<dyn Opens + 'p>,
    ) -> Receiver<'p, OwnConnection, NamedConnection> {
        let mailbox = self
            .scene
            .profile
            .load(&SdkNetworkId::from_proto(self.network.clone()))
            .unwrap()
            .unwrap();
        Receiver::from_parts(
            &self.scene.profile,
            Arc::new(self.scene.profile.device_account().unwrap()),
            OwnConnection(node.clone()),
            NamedConnection(node.clone()),
            opens,
            mailbox,
            self.scene.profile.linking().clone(),
        )
    }
}
