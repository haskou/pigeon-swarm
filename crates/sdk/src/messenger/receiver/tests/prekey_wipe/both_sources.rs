// SPDX-License-Identifier: AGPL-3.0-only
//! Neither source hides the other one (ADR 0021 section 2.14, "Which source is waited for"),
//! whatever the two nodes, the news and the pauses of the program are. The nodes answer in simulated
//! time, and a read is made as on the real connection: a request for a number, then one that is
//! signed over it inside its 30 s and only while a call waits. An answer that does not come in the
//! time of a call is taken by a later one. Cells with a name are the ones in which a source was
//! hidden once; the timings of all others are drawn from a list of seeds. No node that answers each
//! request in time is told as failed in any of them.

use std::{
    hash::{DefaultHasher, Hash as _, Hasher as _},
    sync::{Mutex, MutexGuard},
};

use pigeon_crypto::{
    clock::{Timer as _, TimerSleep},
    identity_records::device_list::RemoteDevice,
    local_protection::MonotonicClock as _,
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    directory::DirectoryRequest,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};

use super::{
    super::{
        super::{InboxReads, SourceRead},
        slow_line::{Line, SlowDirectory, Time},
    },
    daily::ROTATED,
    *,
};
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    port::{
        IntroNode, IntroSigner, NoticeEvent, NotifyError, OwnIntroQueue, OwnMailboxNode, SendPermit,
    },
};

const MINUTE: Duration = Duration::from_mins(1);
/// How long a request waits for its answer, and a number may be signed over.
const REQUEST: Duration = Duration::from_secs(30);
/// How long a read is gone on with.
const READ: Duration = Duration::from_secs(60);
/// The longest wait for the mailbox while the node of the queue answers what it likes, in a program
/// that never pauses.
const BEHIND_THE_QUEUE: Duration = Duration::from_secs(105);
/// The same for the queue: three reads of the mailbox. One ends the round in which the queue was read
/// first, one is of the next round, and one is for news.
const BEHIND_THE_MAILBOX: Duration = Duration::from_mins(3);
/// The same in the calls of a program that pauses for more than a read lasts, while no read of the
/// other source ends. A shorter pause adds as many calls to the time of the mailbox.
const CALLS: usize = 3;
/// The same when both sources answer: each one has turns. A shorter pause adds as many calls to the
/// time of the queue.
const CALLS_FOR_BOTH: usize = 6;
/// After this time without the end of a round the prekey step does not wait for one.
const HOUR: Duration = Duration::from_hours(1);

const SOURCES: [BlobSource; 2] = [BlobSource::Mailbox, BlobSource::IntroQueue];

/// How long the node of one source takes for each request of a read; `None` for no answer.
#[derive(Clone, Copy, Debug)]
struct Answers {
    number: Option<Duration>,
    page: Option<Duration>,
}

/// Two answers of such a node are more than half a minute.
const SLOW: Answers = Answers::after(Duration::from_secs(17));
const SILENT: Answers = Answers {
    number: None,
    page: None,
};
/// The number comes just in time to be signed over, and the page never.
const NUMBER_ALONE: Answers = Answers {
    number: Some(Duration::from_secs(29)),
    page: None,
};

impl Answers {
    const fn after(time: Duration) -> Self {
        Self {
            number: Some(time),
            page: Some(time),
        }
    }

    const fn to(self, step: Step) -> Option<Duration> {
        match step {
            Step::Number => self.number,
            Step::Page => self.page,
        }
    }

    /// How long a read lasts, also one that gets no answer.
    fn lasts(self) -> Duration {
        let page = self.page.unwrap_or(REQUEST);
        self.number.map_or(REQUEST, |number| number + page)
    }

    /// The longer of the two, when both come.
    fn longest(self) -> Option<Duration> {
        Some(self.number?.max(self.page?))
    }
}

fn seconds(seconds: u64) -> Answers {
    Answers::after(Duration::from_secs(seconds))
}

/// What the notify stream of the mailbox tells.
#[derive(Clone, Debug)]
enum News {
    /// It is not up.
    None,
    /// The first message, each one after it, and these times.
    At(Vec<Duration>),
    /// Again and again after this time.
    Every(Duration),
}

/// The requests of a read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Number,
    Page,
}

/// A read that is out.
struct Out {
    asked_at: Duration,
    step: Step,
    sent_at: Duration,
    answer: OnItsWay,
    page: Vec<Vec<u8>>,
    /// A number that came too late to be signed over was asked for anew, once for a read.
    asked_again: bool,
}

/// The connection to one of the nodes. The queues, the notices and what a confirm deletes are the
/// ones of [`Node`]; the time of each answer is added here.
struct Slowly<N> {
    inner: N,
    node: Node,
    source: BlobSource,
    answers: Answers,
    time: Time,
    out: Option<Out>,
    /// The confirm that is out.
    confirm: Option<OnItsWay>,
    log: Log,
}

/// A moment of a cell: the number of the call of the program, and the time on the monotonic clock.
type Moment = (usize, Duration);

/// What the nodes of a cell saw, shared by the connections and the program.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Seen>>);

#[derive(Default)]
struct Seen {
    call: usize,
    asked: Vec<(BlobSource, Moment)>,
    answered: Vec<(BlobSource, Moment)>,
    /// The messages that a call handed out.
    handed_out: Vec<(BlobSource, Moment)>,
}

impl Log {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap()
    }

    fn call_begins(&self) {
        self.seen().call += 1;
    }

    fn call(&self) -> usize {
        self.seen().call
    }

    /// A new read of `source` is asked for at `at`.
    fn asks(&self, source: BlobSource, at: Duration) {
        let mut seen = self.seen();
        let moment = (seen.call, at);
        seen.asked.push((source, moment));
    }

    /// The page of `source` is taken at `at`.
    fn answers(&self, source: BlobSource, at: Duration) {
        let mut seen = self.seen();
        let moment = (seen.call, at);
        seen.answered.push((source, moment));
    }
}

/// A request that was sent, with the sleep that ends with its answer or with its time.
struct OnItsWay {
    wait: TimerSleep,
    is_answered: bool,
}

impl OnItsWay {
    async fn ends(&mut self) -> Result<(), TransportError> {
        (&mut self.wait).await;
        self.is_answered
            .then_some(())
            .ok_or(TransportError::TimedOut)
    }
}

impl<N> Slowly<N> {
    /// A request of `step` that is sent now.
    fn request(&self, step: Step) -> OnItsWay {
        let after = self.answers.to(step).filter(|after| *after < REQUEST);
        OnItsWay {
            wait: TokioTimer.sleep(after.unwrap_or(REQUEST)),
            is_answered: after.is_some(),
        }
    }

    fn send(&mut self, step: Step) {
        let answer = self.request(step);
        let sent_at = self.time.monotonic.now();
        // The page is what the node holds when the request is sent.
        let page = self.node.held(self.source);
        if let Some(out) = &mut self.out {
            (out.step, out.answer, out.sent_at, out.page) = (step, answer, sent_at, page);
        }
    }

    async fn read(&mut self, goes_on: bool) -> Result<Vec<Vec<u8>>, TransportError> {
        self.node.was_asked();
        if !goes_on {
            self.out = None;
        }
        let mut of_an_earlier_call = self.out.is_some();
        if self.out.is_none() {
            self.log.asks(self.source, self.time.monotonic.now());
            self.out = Some(Out {
                asked_at: self.time.monotonic.now(),
                step: Step::Number,
                sent_at: Duration::ZERO,
                answer: self.request(Step::Number),
                page: Vec::new(),
                asked_again: false,
            });
            self.send(Step::Number);
        }
        loop {
            let out = self.out.as_mut().expect("the read is out");
            let ended = tokio::select! {
                biased;
                ended = out.answer.ends() => ended,
                () = self.time.monotonic_is(out.asked_at + READ) => Err(TransportError::TimedOut),
            };
            if let Err(error) = ended {
                self.out = None;
                return Err(error);
            }
            if out.step == Step::Page {
                let page = std::mem::take(&mut out.page);
                self.out = None;
                self.log.answers(self.source, self.time.monotonic.now());
                return Ok(page);
            }
            let age = self.time.monotonic.now().saturating_sub(out.sent_at);
            let is_late = std::mem::take(&mut of_an_earlier_call) && age > REQUEST;
            if is_late && std::mem::replace(&mut out.asked_again, true) {
                self.out = None;
                return Err(TransportError::UnexpectedResponse);
            }
            self.send(if is_late { Step::Number } else { Step::Page });
        }
    }

    /// The answer to a confirm that is asked for now, or was by an earlier call.
    async fn confirmed(&mut self) -> Result<(), TransportError> {
        if self.confirm.is_none() {
            self.confirm = Some(self.request(Step::Page));
        }
        let answer = self.confirm.as_mut().expect("the confirm is out");
        let ended = answer.ends().await;
        self.confirm = None;
        ended
    }
}

impl OwnMailboxNode for Slowly<OwnConnection> {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.inner.register(record, permit).await
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        self.inner.node_peer_id()
    }

    async fn fetch(&mut self, _key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.read(false).await
    }

    async fn fetch_on(&mut self, _key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.read(true).await
    }

    async fn confirm(
        &mut self,
        key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        self.confirmed().await?;
        self.inner.confirm(key, confirm_ts_ms, digests).await
    }

    async fn subscribe_mailbox(&mut self, key: &MailboxKey) -> Result<(), NotifyError> {
        self.inner.subscribe_mailbox(key).await
    }

    async fn next_mailbox_notice(&mut self) -> NoticeEvent {
        self.inner.next_mailbox_notice().await
    }
}

impl IntroNode for Slowly<NamedConnection> {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.inner.send_intro(device, blob, permit).await
    }

    async fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.read(false).await
    }

    async fn read_own_intro_on(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.read(true).await
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        self.confirmed().await?;
        self.inner.confirm_own_intro(own, names, signer).await
    }

    async fn subscribe_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<(), NotifyError> {
        self.inner.subscribe_intro(own, signer).await
    }

    async fn next_intro_notice(&mut self) -> NoticeEvent {
        self.inner.next_intro_notice().await
    }
}

/// How the nodes and a program behave.
#[derive(Clone, Debug)]
struct Cell {
    mailbox: Answers,
    queue: Answers,
    directory: Duration,
    news: News,
    /// The time of one call of the program, and the pause after it.
    window: Duration,
    pause: Duration,
    /// When the first message of each source comes, and the stream of the mailbox tells it.
    first: Duration,
    /// The time between two messages for one source: some rounds have none.
    between: Duration,
    lasts: Duration,
    /// No message comes at all, so only the reads tell.
    is_quiet: bool,
    /// A round has to end in this time also when it is less than an hour.
    has_ends: bool,
}

/// The messages for one source: one waits at a time.
struct Messages {
    source: BlobSource,
    /// The one that waits, with the moment it was put.
    waits: Option<(Vec<u8>, Moment)>,
    /// The calls that ended meanwhile with a message of the other source.
    behind: usize,
    due: Duration,
    number: u32,
}

/// One run of a [`Cell`].
struct Run {
    cell: Cell,
    /// The stream of the mailbox told everything up to then.
    told: Duration,
    time: Time,
    start: Duration,
    node: Node,
    log: Log,
    messages: [Messages; 2],
    faults: Vec<String>,
}

impl Cell {
    /// Windows of two seconds without a pause, and a stream that is up.
    fn of(mailbox: Answers, queue: Answers) -> Self {
        Self {
            mailbox,
            queue,
            directory: Duration::ZERO,
            news: News::At(Vec::new()),
            window: Duration::from_secs(2),
            pause: Duration::ZERO,
            first: Duration::ZERO,
            between: Duration::from_mins(4),
            lasts: Duration::from_mins(8),
            is_quiet: false,
            has_ends: false,
        }
    }

    /// The program calls for `window` seconds and then not for `pause` seconds, for more than an
    /// hour.
    fn pausing(self, window: u64, pause: u64) -> Self {
        Self {
            window: Duration::from_secs(window),
            pause: Duration::from_secs(pause),
            between: Duration::from_mins(9),
            lasts: HOUR + 10 * MINUTE,
            ..self
        }
    }

    fn answers(&self, source: BlobSource) -> Answers {
        match source {
            BlobSource::Mailbox => self.mailbox,
            BlobSource::IntroQueue => self.queue,
        }
    }

    /// Whether the messages of `source` have to arrive: its node answers, and its read has an end in
    /// one call or, after a pause that is shorter than a read, in the next one.
    fn arrives(&self, source: BlobSource) -> bool {
        let Some(answer) = self.answers(source).longest() else {
            return false;
        };
        let fits = |time: Duration| time + SECOND / 2 < self.window;
        self.pause.is_zero()
            || fits(answer * 2)
            || (fits(answer) && self.window + self.pause < READ && answer * 2 <= self.pause)
    }

    /// Runs the cell over a fresh receiver of `bob`, whose retired pair is sent at each opening, and
    /// says what is wrong with it.
    async fn run(self, bob: &Bob, time: &Time) -> Vec<String> {
        let news_is_up = !matches!(self.news, News::None);
        let (pause, lasts) = (self.pause, self.lasts);
        let mut run = Run::of(self, time);
        let directory = IntroDirectory::default();
        let line: Line<DirectoryRequest> = Line::answering_after(run.cell.directory);
        let slow = SlowDirectory::new(directory.clone(), line);
        let mut receiver = run
            .receiver(bob)
            .with_directory(Box::new(DirectoryClient::new(slow).for_receiver()));
        if news_is_up {
            // The stream came up before the nodes got so: the first round that ends brings it up.
            receiver.notices.mailbox_framed(NoticeEvent::Notice);
        }

        if pause.is_zero() {
            time.during(async {
                while run.lasted() < lasts {
                    run.call(&mut receiver).await;
                }
            })
            .await;
        }
        while run.lasted() < lasts {
            time.during(run.call(&mut receiver)).await;
            time.passes_at_once(pause).await;
        }
        run.judged(directory.bundle_versions().len())
    }
}

impl Run {
    fn of(cell: Cell, time: &Time) -> Self {
        let node = Node::default();
        if !matches!(cell.news, News::None) {
            for source in SOURCES {
                node.script_subscribes(source, &[Ok(())]);
            }
        }
        let first = cell.first;
        Self {
            cell,
            told: Duration::ZERO,
            time: time.clone(),
            start: time.monotonic.now(),
            node,
            log: Log::default(),
            messages: SOURCES.map(|source| Messages {
                source,
                waits: None,
                behind: 0,
                due: first,
                number: 0,
            }),
            faults: Vec::new(),
        }
    }

    fn receiver<'bob>(
        &self,
        bob: &'bob Bob,
    ) -> Receiver<'bob, Slowly<OwnConnection>, Slowly<NamedConnection>> {
        let profile = &bob.peer.profile;
        let mailbox = profile
            .load(&SdkNetworkId::from_proto(public()))
            .unwrap()
            .expect("the mailbox was made");
        Receiver::from_parts(
            profile,
            Arc::new(profile.device_account().unwrap()),
            self.connection(OwnConnection(self.node.clone()), BlobSource::Mailbox),
            self.connection(NamedConnection(self.node.clone()), BlobSource::IntroQueue),
            Box::new(ScriptedOpens::default()),
            mailbox,
            profile.linking().clone(),
        )
        .with_clock(Arc::new(bob.clock.clone()))
    }

    fn connection<N>(&self, inner: N, source: BlobSource) -> Slowly<N> {
        Slowly {
            inner,
            node: self.node.clone(),
            source,
            answers: self.cell.answers(source),
            time: self.time.clone(),
            out: None,
            confirm: None,
            log: self.log.clone(),
        }
    }

    fn lasted(&self) -> Duration {
        self.time.monotonic.now().saturating_sub(self.start)
    }

    fn now(&self) -> Moment {
        (self.log.call(), self.time.monotonic.now())
    }

    /// One call of the program.
    async fn call(
        &mut self,
        receiver: &mut Receiver<'_, Slowly<OwnConnection>, Slowly<NamedConnection>>,
    ) {
        self.log.call_begins();
        let left = self.cell.lasts.saturating_sub(self.lasted());
        // Never shorter than a tick of the clocks, which would not move then.
        let window = self.cell.window.min(left).max(SECOND);
        let outcome = tokio::select! {
            biased;
            () = self.world() => unreachable!("it has no end"),
            outcome = receiver.receive(window, SECOND) => outcome,
        };
        match outcome {
            Ok(outcome) => self.arrived(&text_of(Some(outcome))),
            Err(SdkError::NothingReceived | SdkError::Transport(_)) => {}
            Err(error) => panic!("{:?}: {error}", self.cell),
        }
        self.check_told(&receiver.inbox_reads());
    }

    /// A source whose node answers each request of a read in time never counts as failed.
    fn check_told(&mut self, reads: &InboxReads) {
        for (source, told) in [
            (BlobSource::Mailbox, reads.mailbox()),
            (BlobSource::IntroQueue, reads.intro_queue()),
        ] {
            let answers = self.cell.answers(source).longest();
            let works = answers.is_some_and(|longest| longest < REQUEST);
            if works && matches!(told, SourceRead::Failed(_)) {
                let lasted = self.lasted();
                self.faults
                    .push(format!("{source:?} is told as {told:?} after {lasted:?}"));
            }
        }
    }

    /// What happens at the nodes while a call waits: the message that is due for each source, and
    /// the notices.
    async fn world(&mut self) {
        loop {
            let (now, lasted) = (self.now(), self.lasted());
            for messages in &mut self.messages {
                let source = messages.source;
                let is_due = messages.waits.is_none() && lasted >= messages.due;
                if !is_due || self.cell.is_quiet || !self.cell.arrives(source) {
                    continue;
                }
                messages.number += 1;
                let mut text = vec![u8::from(source == BlobSource::Mailbox); 40];
                text.extend(messages.number.to_be_bytes());
                self.node.put(source, text.clone());
                messages.waits = Some((text, now));
                messages.due = lasted + self.cell.between;
                if !matches!(self.cell.news, News::None) {
                    self.node.notice(source);
                }
            }
            if self.tells(lasted) {
                self.node.notice(BlobSource::Mailbox);
            }
            TokioTimer.sleep(SECOND / 5).await;
        }
    }

    /// Whether the stream of the mailbox tells something of its own by `now`.
    fn tells(&mut self, now: Duration) -> bool {
        let is_new = |at: Duration| (at.is_zero() || self.told < at) && at <= now;
        let tells = match &self.cell.news {
            News::None => false,
            News::At(times) => times.iter().chain([&self.cell.first]).any(|at| is_new(*at)),
            News::Every(time) => now >= self.told + *time,
        };
        if tells || matches!(self.cell.news, News::At(_)) {
            self.told = now;
        }
        tells
    }

    fn arrived(&mut self, text: &[u8]) {
        let waits = |messages: &Messages| {
            let waits = messages.waits.as_ref();
            waits.is_some_and(|(waiting, _)| waiting == text)
        };
        let Some(at) = self.messages.iter().position(waits) else {
            return self
                .faults
                .push("a message came that did not wait".to_owned());
        };
        self.check_wait(at);
        let handed_out = (self.messages[at].source, self.now());
        self.log.seen().handed_out.push(handed_out);
        self.messages[at].waits = None;
        self.messages[at].behind = 0;
        let other = &mut self.messages[1 - at];
        other.behind += usize::from(other.waits.is_some());
    }

    /// The message that waits in `self.messages[at]`, if there is one, waits no longer than the bound.
    fn check_wait(&mut self, at: usize) {
        let source = self.messages[at].source;
        let Some((_, (call, since))) = self.messages[at].waits else {
            return;
        };
        let (this_call, now) = self.now();
        let (calls, waited) = (this_call - call + 1, now.saturating_sub(since));
        // A call may end in the confirm that comes before the message, which the next one hands out.
        let confirm = self.cell.answers(source).longest().unwrap_or_default();
        let is_cut = !self.cell.pause.is_zero() && confirm * 3 + SECOND / 2 >= self.cell.window;
        let calls_more = self.messages[at].behind.min(1) + usize::from(is_cut);
        let too_long = self.is_too_long(source, calls, waited, calls_more);
        if too_long {
            self.faults.push(format!(
                "a message of {source:?} waits {calls} calls, {waited:?}"
            ));
        }
    }

    /// Whether `source`, whose messages arrive, may not wait for so many calls or for so long. A call
    /// that hands out a message may have no time for the other read, which are the `calls_more`.
    fn is_too_long(
        &self,
        source: BlobSource,
        calls: usize,
        waited: Duration,
        calls_more: usize,
    ) -> bool {
        let other = SOURCES.into_iter().find(|other| *other != source);
        let other = other.expect("there are two");
        // The bound is for the other source, which may hand out one message before. Then the read of
        // this one begins, and a read that is out when the message comes does not have it.
        let time_of = |source| self.cell.answers(source).longest().unwrap_or_default();
        let own = time_of(source) * 5 + time_of(other) * 3 + 2 * SECOND;
        let bound = match source {
            BlobSource::Mailbox => BEHIND_THE_QUEUE + own,
            BlobSource::IntroQueue => BEHIND_THE_MAILBOX + own,
        };
        if self.cell.pause > READ {
            let bound = if self.cell.arrives(other) {
                CALLS_FOR_BOTH
            } else {
                CALLS
            };
            calls > bound + calls_more
        } else if self.cell.pause.is_zero() {
            waited > bound
        } else {
            // Each read that has to end before may do so in the next call.
            let calls = match source {
                BlobSource::Mailbox => CALLS,
                BlobSource::IntroQueue => CALLS_FOR_BOTH,
            };
            let calls = u32::try_from(calls + calls_more).expect("a few");
            waited > bound + (self.cell.window + self.cell.pause) * calls
        }
    }

    /// The times of `moments` that are of `source`, with the end of the run.
    fn times_of(
        &self,
        source: BlobSource,
        moments: impl Fn(&Seen) -> &Vec<(BlobSource, Moment)>,
    ) -> Vec<Moment> {
        let seen = self.log.seen();
        let moments = moments(&seen).iter().filter(|(of, _)| *of == source);
        let mut times: Vec<Moment> = moments.map(|(_, moment)| *moment).collect();
        drop(seen);
        times.push(self.now());
        times
    }

    /// Whatever its node does, `source` is asked again and again, and one whose messages arrive has
    /// a read that ends within the bound, unless one call waits for the streams of both, which are up
    /// and tell nothing.
    fn check_reads(&mut self, source: BlobSource) {
        let is_one_call = self.cell.window >= self.cell.lasts;
        if is_one_call && matches!(self.cell.news, News::At(_)) {
            return;
        }
        let period = self.cell.window + self.cell.pause;
        let mut last = (1, self.start);
        for moment in self.times_of(source, |seen| &seen.asked) {
            let (calls, waited) = (moment.0 - last.0, moment.1.saturating_sub(last.1));
            let too_long = if self.cell.pause > READ {
                // Two calls for each source, and one that ends with the errors of both. A message of
                // the other source ends a call too.
                let handed_out = &self.log.seen().handed_out;
                let between = |(of, at): &&(BlobSource, Moment)| {
                    *of != source && (last.0..=moment.0).contains(&at.0)
                };
                calls > 5 + handed_out.iter().filter(between).count()
            } else if self.cell.pause.is_zero() {
                waited > BEHIND_THE_MAILBOX + READ
            } else {
                waited > BEHIND_THE_MAILBOX + READ + period * 3
            };
            // Under steady news a healthy mailbox is asked for as soon as the queue lets go of it: its
            // own read, the bound and the floor of the reads.
            let is_held = source == BlobSource::Mailbox
                && self.cell.is_quiet
                && self.cell.pause.is_zero()
                && matches!(self.cell.news, News::Every(_))
                && self.cell.mailbox.longest().is_some_and(|answer| {
                    answer <= 3 * SECOND && waited > BEHIND_THE_QUEUE + answer * 2 + SECOND
                });
            if too_long || is_held {
                self.faults.push(format!(
                    "{source:?} is not asked for {calls} calls, {waited:?}"
                ));
            }
            last = moment;
        }
        if !self.cell.arrives(source) {
            return;
        }
        // With its stream up a source is not read again before there is news.
        let at_rest = match self.cell.news {
            News::At(_) => READ,
            News::None | News::Every(_) => Duration::ZERO,
        };
        let mut last = (0, self.start);
        for moment in self.times_of(source, |seen| &seen.answered) {
            let waited = moment.1.saturating_sub(last.1).saturating_sub(at_rest);
            let calls = moment.0 - last.0;
            if self.is_too_long(source, calls, waited, 1) {
                self.faults.push(format!(
                    "no read of {source:?} ends for {calls} calls, {waited:?}"
                ));
            }
            last = moment;
        }
    }

    /// Everything that was wrong, with the `bundles` that the directory got.
    fn judged(mut self, bundles: usize) -> Vec<String> {
        for (at, source) in SOURCES.into_iter().enumerate() {
            self.check_wait(at);
            self.check_reads(source);
        }
        // The step waits for the end of a round for an hour. Without a pause one ends before, unless
        // the two reads are longer than the minute for which an outcome counts.
        let is_short = |source| self.cell.answers(source).lasts() <= Duration::from_secs(34);
        let is_over = self.cell.has_ends
            || self.cell.lasts > HOUR + 5 * MINUTE
            || (self.cell.pause.is_zero() && SOURCES.into_iter().all(is_short));
        if bundles > 1 || (is_over && bundles == 0) {
            self.faults.push(format!("the bundle went {bundles} times"));
        }
        self.faults
    }
}

/// Bob, whose first pair is due, and the time that passes.
async fn bob() -> (Bob, Time) {
    let bob = Bob::new().await;
    let time = Time::from(bob.clock.clone());
    let peer = bob.peer.reopened_in(&time.environment());
    let bob = Bob { peer, ..bob };
    bob.at(ROTATED + SECOND);
    (bob, time)
}

/// Runs `cells` and expects no fault in any of them.
async fn nothing_hides_a_source_in(cells: impl IntoIterator<Item = (String, Cell)>) {
    let (bob, time) = bob().await;
    let mut wrong = Vec::new();
    for (name, cell) in cells {
        let faults = cell.clone().run(&bob, &time).await;
        if !faults.is_empty() {
            wrong.push(format!("{name}: {faults:?}\n  {cell:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `cell` with its first message and its notice at each of the seconds in which the two reads that
/// are out had an age that hid a source once.
fn at_each_second(name: &str, cell: &Cell) -> Vec<(String, Cell)> {
    let at = |second| Cell {
        first: Duration::from_secs(second),
        ..cell.clone()
    };
    [56, 57]
        .into_iter()
        .chain(61..=68)
        .map(|second| (format!("{name}, notice after {second} s"), at(second)))
        .collect()
}

// Two reads of different ages

#[tokio::test(start_paused = true)]
async fn one_notice_makes_no_source_lose_its_turn_again_and_again() {
    let alone_at_the_queue = Cell {
        lasts: Duration::from_mins(5),
        ..Cell::of(seconds(3), NUMBER_ALONE)
    };
    let alone_at_the_mailbox = Cell {
        lasts: Duration::from_mins(5),
        ..Cell::of(NUMBER_ALONE, seconds(3))
    };
    let cells = [
        at_each_second("number alone at the queue", &alone_at_the_queue),
        at_each_second("number alone at the mailbox", &alone_at_the_mailbox),
        at_each_second("two slow nodes", &Cell::of(SLOW, SLOW)),
    ];
    nothing_hides_a_source_in(cells.concat()).await;
}

/// The old read gets to its end in the middle of a call, so the new one begins there.
#[tokio::test(start_paused = true)]
async fn a_read_that_began_late_in_a_call_does_not_use_up_the_turn() {
    let quiet = |news, mailbox, queue, window: u64, pause: u64| Cell {
        news,
        pause: Duration::from_millis(pause),
        is_quiet: true,
        lasts: Duration::from_mins(30),
        ..Cell::of(mailbox, queue).pausing(window, 0)
    };
    let mut cells = Vec::new();
    for pause in 54..=59 {
        let cell = quiet(News::None, seconds(2), seconds(2), 5, pause * 1_000);
        cells.push((format!("short calls, pause {pause}"), cell));
    }
    // Here the connection of the mailbox sees the end of its 60 s before a call does.
    let number = |number, page| Answers {
        number: Some(Duration::from_millis(number)),
        page: Some(Duration::from_millis(page)),
    };
    let mailbox = Answers::after(Duration::from_millis(12_103));
    let cell = quiet(News::None, mailbox, number(29_000, 5_770), 40, 31_860);
    cells.push(("long calls".to_owned(), cell));
    // The late read has its number in the first call and not its page.
    let mailbox = Answers::after(Duration::from_millis(19_031));
    let cell = quiet(
        News::Every(SECOND),
        mailbox,
        number(29_000, 279),
        40,
        40_444,
    );
    cells.push(("a read as long as a call".to_owned(), cell));
    nothing_hides_a_source_in(cells).await;
}

/// The queue has 45 s of its old read and 60 s of a new one, and then the mailbox is asked for, also
/// when a read of it was cut by that turn and so took long.
#[tokio::test(start_paused = true)]
async fn the_queue_lets_go_of_a_mailbox_with_steady_news_within_the_bound() {
    let mut cells = Vec::new();
    for (window, every) in [(2, 7), (5, 1), (60, 7)] {
        for number in [27_800, 29_000] {
            let queue = Answers {
                number: Some(Duration::from_millis(number)),
                page: None,
            };
            let cell = Cell {
                news: News::Every(Duration::from_secs(every)),
                window: Duration::from_secs(window),
                is_quiet: true,
                ..Cell::of(seconds(3), queue)
            };
            cells.push((format!("windows of {window} s, {number} ms"), cell));
        }
    }
    nothing_hides_a_source_in(cells).await;
}

// Rounds with no end

/// Each read fits in a call, and both of them do not. No round of such a program ends, for its two
/// outcomes are never of the same minute, so the prekey step comes after an hour without one.
#[tokio::test(start_paused = true)]
async fn each_source_gets_a_whole_call_when_both_do_not_fit_in_one() {
    let mut cells = Vec::new();
    for (mailbox, queue) in [(1, 2), (2, 1), (2, 2)] {
        for news in [News::None, News::At(Vec::new()), News::Every(SECOND / 5)] {
            let cell = Cell {
                news,
                ..Cell::of(seconds(mailbox), seconds(queue)).pausing(5, 120)
            };
            cells.push((format!("{mailbox} s and {queue} s"), cell));
        }
    }
    nothing_hides_a_source_in(cells).await;
}

// Slow and silent nodes

#[tokio::test(start_paused = true)]
async fn a_node_that_is_slow_or_silent_hides_no_other_source() {
    let mut cells = Vec::new();
    let every = || News::Every(SECOND / 5);
    for bad in [SLOW, SILENT] {
        for news in [News::None, News::At(Vec::new()), every()] {
            for (mailbox, queue) in [(seconds(1), bad), (bad, seconds(1)), (bad, SLOW)] {
                let cell = Cell {
                    news: news.clone(),
                    ..Cell::of(mailbox, queue).pausing(5, 120)
                };
                cells.push(("calls with pauses".to_owned(), cell));
            }
        }
        // The connection sees the end of the 60 s of the queue before a call does.
        for news in [News::None, every()] {
            let windows = Cell {
                news: news.clone(),
                ..Cell::of(bad, SLOW)
            };
            let one_call = Cell {
                window: windows.lasts,
                ..windows.clone()
            };
            cells.push(("windows".to_owned(), windows));
            cells.push(("one call".to_owned(), one_call));
        }
    }
    nothing_hides_a_source_in(cells).await;
}

/// A source that never answers has failed after its turn, which ends a round of the other one. The time
/// is less than an hour, so the prekey step tells it. With the shorter pause the turn of the silent
/// source ends in one call, and the read of the other one in the next.
#[tokio::test(start_paused = true)]
async fn a_silent_source_does_not_keep_a_round_from_its_end() {
    let mut cells = Vec::new();
    for (bad, healthy, pause) in [
        (SILENT, 1, 120),
        (NUMBER_ALONE, 1, 120),
        (NUMBER_ALONE, 3, 20),
    ] {
        for news in [News::None, News::Every(SECOND / 5)] {
            for (mailbox, queue) in [(seconds(healthy), bad), (bad, seconds(healthy))] {
                let cell = Cell {
                    news: news.clone(),
                    is_quiet: true,
                    has_ends: true,
                    lasts: 30 * MINUTE,
                    ..Cell::of(mailbox, queue).pausing(5, pause)
                };
                cells.push((format!("pause {pause} s"), cell));
            }
        }
    }
    nothing_hides_a_source_in(cells).await;
}

// What is told of a read whose number was asked for anew

/// Both nodes need 20 s for each answer. The queue is asked at 40 s. Its number comes while the mailbox
/// is read again, so it is over 30 s old when a call takes it, and the second number has no time left.
/// The node answers the next read, or is gone by then.
#[tokio::test(start_paused = true)]
async fn a_read_with_too_little_time_for_its_second_number_is_no_failure_of_the_node() {
    let (bob, time) = bob().await;
    for news in [News::None, News::At(Vec::new())] {
        for is_gone in [false, true] {
            let mut run = Run::of(
                Cell {
                    news: news.clone(),
                    first: Duration::from_secs(42),
                    is_quiet: true,
                    ..Cell::of(seconds(20), seconds(20))
                },
                &time,
            );
            let mut receiver = run.receiver(&bob);
            if !matches!(news, News::None) {
                receiver.notices.mailbox_framed(NoticeEvent::Notice);
            }
            let reads_of_the_queue = |run: &Run| {
                let seen = run.log.seen();
                let asked = seen.asked.iter();
                asked
                    .filter(|(source, _)| *source == BlobSource::IntroQueue)
                    .count()
            };

            while reads_of_the_queue(&run) < 2 {
                assert!(run.lasted() < 5 * MINUTE, "the queue is asked again");
                time.during(run.call(&mut receiver)).await;
                if is_gone && run.lasted() >= Duration::from_secs(90) {
                    receiver.intro_node.answers = SILENT;
                }
            }
            let since = Duration::from_secs(60);
            assert!(
                matches!(receiver.inbox_reads().intro_queue(), SourceRead::NoAnswer { waited } if *waited >= since),
                "{news:?}: {:?}",
                receiver.inbox_reads()
            );
            assert_eq!(receiver.last_intro_error(), None);

            let second = run.lasted();
            while matches!(
                receiver.inbox_reads().intro_queue(),
                SourceRead::NoAnswer { .. }
            ) {
                assert!(run.lasted() < 5 * MINUTE, "the second read ends");
                time.during(run.call(&mut receiver)).await;
            }
            let told = receiver.inbox_reads().intro_queue().clone();
            if is_gone {
                assert_eq!(told, SourceRead::Failed(TransportError::TimedOut));
                let waited = run.lasted().saturating_sub(second);
                assert!(waited <= REQUEST + 2 * SECOND, "{waited:?}");
            } else {
                assert_eq!(told, SourceRead::Answered);
                assert_eq!(run.faults, [""; 0]);
            }
        }
    }
}

// Timings that nobody chose

/// How many cells are drawn: the seeds from 0 on.
const SEEDS: u64 = 40;

/// The draws of a seed: the same in every run with one Rust release, whose hasher makes them.
struct Draws {
    seed: u64,
    drawn: u64,
}

impl Draws {
    fn below(&mut self, end: u64) -> u64 {
        self.drawn += 1;
        let mut hasher = DefaultHasher::new();
        (self.seed, self.drawn).hash(&mut hasher);
        hasher.finish() % end
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        let at = self.below(all.len().try_into().expect("a few"));
        all[usize::try_from(at).expect("a few")]
    }

    fn millis(&mut self, from: u64, to: u64) -> Duration {
        Duration::from_millis(from + self.below(to - from))
    }

    /// The time of an answer of a node that does what it likes.
    fn answer(&mut self) -> Option<Duration> {
        match self.below(6) {
            0 => None,
            1 => Some(Duration::from_secs(29)),
            2 => Some(Duration::from_millis(29_900)),
            3 => Some(Duration::from_secs(17)),
            4 => Some(self.millis(100, 29_900)),
            _ => Some(self.millis(100, 8_000)),
        }
    }

    fn news(&mut self, lasts: Duration) -> News {
        let lasts = lasts.as_secs();
        let (times, until) = match self.below(6) {
            0 => return News::None,
            1 => return News::Every(Duration::from_millis(self.one_of(&[200, 1_000, 7_000]))),
            2 => (0, 1),
            3 => (1, 300),
            4 => (6, 300),
            _ => (30, lasts),
        };
        let times = (0..times).map(|_| Duration::from_secs(self.below(until)));
        News::At(times.collect())
    }
}

/// The cell of `seed`: one node is healthy, so its read fits in a call when the program pauses, and
/// the other one does what it likes.
fn drawn(seed: u64) -> Cell {
    let mut draws = Draws { seed, drawn: 0 };
    let mut window = Duration::from_secs(draws.one_of(&[2, 2, 3, 5, 5, 10, 20, 30, 40]));
    let pause = match draws.below(5) {
        0 | 1 => Duration::ZERO,
        2 => draws.millis(1_000, 30_000),
        // A read that a call leaves out is about a minute old at the next one.
        3 => draws.millis(60_000 - window.as_secs() * 900, 70_000),
        _ => draws.millis(60_000, 200_000),
    };
    let mut healthy =
        Duration::from_millis(draws.one_of(&[100, 500, 1_000, 2_000, 3_000, 5_000, 8_000, 14_000]));
    let mut lasts = Duration::from_mins(8);
    let mut directory = Duration::ZERO;
    if pause.is_zero() {
        directory = draws.millis(0, 5_000);
        if draws.below(4) == 0 {
            window = lasts;
        }
    } else {
        let fits = window.checked_sub(Duration::from_millis(700));
        let longest = fits.expect("a window is longer") / 2;
        healthy = healthy.min(longest);
        if draws.below(3) == 0 {
            healthy = longest;
        }
        // As long as eight minutes of calls take.
        let calls = u32::try_from(lasts.as_secs() / window.as_secs()).expect("a few");
        lasts = ((window + pause) * calls).min(HOUR + 10 * MINUTE);
    }
    let healthy = Answers::after(healthy);
    let other = Answers {
        number: draws.answer(),
        page: draws.answer(),
    };
    let (mailbox, queue) = draws.one_of(&[(healthy, other), (other, healthy)]);
    Cell {
        directory,
        news: draws.news(lasts),
        window,
        pause,
        first: draws.millis(0, 120_000),
        between: if pause.is_zero() {
            Duration::from_mins(4)
        } else {
            Duration::from_mins(9)
        },
        lasts,
        is_quiet: draws.below(3) == 0,
        ..Cell::of(mailbox, queue)
    }
}

#[tokio::test(start_paused = true)]
async fn no_drawn_timing_hides_a_source_or_holds_back_the_prekey_step() {
    let cells = (0..SEEDS).map(|seed| (format!("seed {seed}"), drawn(seed)));
    nothing_hides_a_source_in(cells).await;
}
