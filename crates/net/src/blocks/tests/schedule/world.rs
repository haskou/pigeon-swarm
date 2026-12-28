// SPDX-License-Identifier: AGPL-3.0-only
//! Whole downloads without a stream. A script says what comes next on a stream
//! and when, and every order is checked against what a download can do.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    time::Duration,
};

use libp2p::PeerId;
use pigeon_proto::{block_protocol::BlockRange, object_manifest::ObjectManifest};

use super::{
    super::super::{
        AskError, DownloadSettings,
        schedule::{End, Event, Order, Schedule, Source, StreamId},
    },
    START, limits, seconds,
};
use crate::bulk::OpenFailure;

/// More events than any download of a test has.
const MOST_EVENTS: usize = 100_000;

/// What a stream waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Waits {
    /// To be open.
    Open,
    /// This block. `first` tells the first one of a range.
    Block { index: u64, first: bool },
    /// The sink.
    Sink,
}

/// A stream that waits.
#[derive(Debug, Clone, Copy)]
pub(super) struct Waiting {
    pub(super) stream: StreamId,
    pub(super) source: usize,
    pub(super) waits: Waits,
}

impl Waiting {
    /// What it waits for.
    pub(super) const fn comes(self) -> Event {
        match self.waits {
            Waits::Open => Event::Opened(self.stream),
            Waits::Block { .. } => Event::Verified(self.stream),
            Waits::Sink => Event::Kept(self.stream),
        }
    }

    /// The end of an answer, or of a try to open the stream.
    pub(super) fn fails(self, open: OpenFailure, ask: AskError) -> Event {
        match self.waits {
            Waits::Open => Event::OpenFailed(self.stream, open),
            Waits::Block { .. } | Waits::Sink => Event::AskFailed(self.stream, ask),
        }
    }

    /// Nothing comes, and the time of the answer runs out.
    pub(super) fn silent(self, settings: &DownloadSettings) -> (Duration, Event) {
        let time = match self.waits {
            Waits::Block { first: true, .. } => settings.timeouts.first_byte(),
            _ => settings.timeouts.block(),
        };
        (time, self.fails(OpenFailure::TimedOut, AskError::TimedOut))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    Opening,
    /// Open, without a range.
    Idle,
    /// These blocks are still to come.
    Answering(Range<u64>),
    /// The sink takes this block, and the others come after it.
    Writing(u64, Range<u64>),
}

#[derive(Debug)]
struct Line {
    source: usize,
    stage: Stage,
}

/// How a download went.
#[derive(Debug)]
pub(super) struct Report {
    pub(super) end: End,
    pub(super) time: Duration,
    /// Each range that was asked for, with its time and its source.
    pub(super) asked: Vec<(Duration, usize, Range<u64>)>,
}

/// One download. `script` says after which time which event comes for a stream
/// that waits.
pub(super) struct World<S> {
    schedule: Schedule,
    object: ObjectManifest,
    settings: DownloadSettings,
    sources: Vec<Source>,
    wanted: Vec<Range<u64>>,
    script: S,
    now: Duration,
    lines: BTreeMap<StreamId, Line>,
    /// What comes, with its time and its place among events of one time.
    due: BTreeMap<(Duration, u64), (StreamId, Event)>,
    events: u64,
    verified: BTreeSet<u64>,
    kept: BTreeSet<u64>,
    asked: Vec<(Duration, usize, Range<u64>)>,
    holders: BTreeSet<PeerId>,
}

impl<S: FnMut(Waiting) -> (Duration, Event)> World<S> {
    pub(super) fn new(
        object: &ObjectManifest,
        wanted: &[Range<u64>],
        sources: &[Source],
        settings: DownloadSettings,
        script: S,
    ) -> Self {
        let schedule = Schedule::new(&limits(settings), object, wanted, sources);
        Self {
            schedule: schedule.expect("a schedule"),
            object: *object,
            settings,
            sources: sources.to_vec(),
            wanted: wanted.to_vec(),
            script,
            now: START,
            lines: BTreeMap::new(),
            due: BTreeMap::new(),
            events: 0,
            verified: BTreeSet::new(),
            kept: BTreeSet::new(),
            asked: Vec::new(),
            holders: BTreeSet::new(),
        }
    }

    /// Runs the download to its end.
    pub(super) fn run(mut self) -> Report {
        let end = self.steps(MOST_EVENTS);
        let end = end.expect("a download that ends");
        let later = self.schedule.on(Event::Time, self.now + seconds(1000));
        assert_eq!(later, [], "orders after the end");
        Report {
            end,
            time: self.now,
            asked: self.asked,
        }
    }

    /// Runs at most `count` events.
    pub(super) fn steps(&mut self, count: usize) -> Option<End> {
        if let Some(end) = self.event(Event::Time) {
            return Some(end);
        }
        for _ in 0..count {
            let event = self.next_event();
            if let Some(end) = self.event(event) {
                return Some(end);
            }
        }
        None
    }

    /// The ranges that were asked for so far.
    pub(super) fn asked(&self) -> &[(Duration, usize, Range<u64>)] {
        &self.asked
    }

    /// Moves the time to what comes next.
    fn next_event(&mut self) -> Event {
        let timer = self.schedule.next_time();
        assert!(
            timer.is_none_or(|timer| timer > self.now),
            "{timer:?} is not after {:?}",
            self.now
        );
        let due = self.due.first_key_value().map(|((time, _), _)| *time);
        match (due, timer) {
            (Some(due), timer) if timer.is_none_or(|timer| due <= timer) => {
                self.now = due;
                let (_, (_, event)) = self.due.pop_first().expect("an event");
                event
            }
            (_, timer) => {
                self.now = timer.expect("a next time: nothing is due, so the download hangs");
                Event::Time
            }
        }
    }

    /// Gives one event to the schedule and follows its orders.
    fn event(&mut self, event: Event) -> Option<End> {
        self.happens(&event);
        let orders = self.schedule.on(event, self.now);
        let end = orders
            .iter()
            .position(|order| matches!(order, Order::End(_)));
        if let Some(place) = end {
            assert_eq!(place + 1, orders.len(), "orders after the end: {orders:?}");
        }
        for order in orders {
            match order {
                Order::Open { stream, source } => self.open(stream, source),
                Order::Ask { stream, range } => self.ask(stream, range),
                Order::Close(stream) => self.close(stream),
                Order::End(end) => {
                    self.check_end(end);
                    return Some(end);
                }
            }
        }
        self.check();
        None
    }

    /// What an event changes at the streams.
    fn happens(&mut self, event: &Event) {
        match event {
            Event::Time => {}
            Event::Opened(stream) => {
                self.asks_holder(*stream);
                self.line(*stream).stage = Stage::Idle;
            }
            Event::OpenFailed(stream, failure) => {
                if !matches!(failure, OpenFailure::Relayed | OpenFailure::ConnectionFull) {
                    self.asks_holder(*stream);
                }
                self.lines.remove(stream);
            }
            Event::AskFailed(stream, _) => {
                self.lines.remove(stream);
            }
            Event::Verified(stream) => {
                let line = self.line(*stream);
                let Stage::Answering(blocks) = &mut line.stage else {
                    panic!("a block on a stream without a range");
                };
                let block = blocks.next().expect("a block that was asked for");
                line.stage = Stage::Writing(block, blocks.clone());
                assert!(self.verified.insert(block), "block {block} came twice");
                self.wait(*stream, Waits::Sink);
            }
            Event::Kept(stream) => {
                let line = self.line(*stream);
                let Stage::Writing(block, blocks) = line.stage.clone() else {
                    panic!("a kept block on a stream that has none");
                };
                line.stage = if blocks.is_empty() {
                    Stage::Idle
                } else {
                    Stage::Answering(blocks.clone())
                };
                self.kept.insert(block);
                if !blocks.is_empty() {
                    let (index, first) = (blocks.start, false);
                    self.wait(*stream, Waits::Block { index, first });
                }
            }
        }
    }

    fn asks_holder(&mut self, stream: StreamId) {
        let source = self.line(stream).source;
        self.holders.insert(self.sources[source].peer);
    }

    fn line(&mut self, stream: StreamId) -> &mut Line {
        self.lines.get_mut(&stream).expect("a stream that is there")
    }

    /// Lets the script say what comes for a stream.
    fn wait(&mut self, stream: StreamId, waits: Waits) {
        let source = self.line(stream).source;
        let (time, event) = (self.script)(Waiting {
            stream,
            source,
            waits,
        });
        self.events += 1;
        self.due
            .insert((self.now + time, self.events), (stream, event));
    }

    fn open(&mut self, stream: StreamId, source: usize) {
        let stage = Stage::Opening;
        let before = self.lines.insert(stream, Line { source, stage });
        assert!(before.is_none(), "{stream:?} is there already");
        self.wait(stream, Waits::Open);
    }

    fn ask(&mut self, stream: StreamId, range: BlockRange) {
        assert_eq!(range.check_against(&self.object), Ok(()), "{range:?}");
        assert!(range.count() <= self.settings.range_blocks, "{range:?}");
        let blocks = range.first()..range.end();
        let line = self.line(stream);
        assert_eq!(line.stage, Stage::Idle, "a range for a stream that has one");
        line.stage = Stage::Answering(blocks.clone());
        let source = line.source;
        let (start, end) = (blocks.start, blocks.end);
        let inside = |part: &Range<u64>| part.start <= start && end <= part.end;
        assert!(self.wanted.iter().any(inside), "{blocks:?} is not wanted");
        self.asked.push((self.now, source, blocks));
        let (index, first) = (start, true);
        self.wait(stream, Waits::Block { index, first });
    }

    fn close(&mut self, stream: StreamId) {
        let line = self.lines.remove(&stream).expect("a stream to close");
        assert!(
            !matches!(line.stage, Stage::Writing(..)),
            "{stream:?} is closed while the sink takes its block"
        );
        self.due.retain(|_, (of, _)| *of != stream);
    }

    /// What holds after every event.
    fn check(&self) {
        let mut asked: Vec<_> = self
            .lines
            .values()
            .filter_map(|line| match &line.stage {
                Stage::Answering(blocks) => Some((blocks.start, blocks.end)),
                Stage::Idle => panic!("an open stream without a range"),
                Stage::Opening | Stage::Writing(..) => None,
            })
            .collect();
        asked.sort_unstable();
        let apart = asked.windows(2).all(|two| two[0].1 <= two[1].0);
        assert!(apart, "a block is asked for twice at once: {asked:?}");
        for (start, end) in asked {
            let again = self.verified.range(start..end).next();
            assert_eq!(again, None, "a block that came is asked for again");
        }

        assert!(self.lines.len() <= self.settings.streams_in_all);
        for (place, source) in self.sources.iter().enumerate() {
            let on_source = |line: &&Line| line.source == place;
            let held = self.lines.values().filter(on_source).count();
            assert!(held <= source.streams, "{held} streams on source {place}");
            let of_peer = self
                .sources
                .iter()
                .enumerate()
                .filter(|(_, other)| other.peer == source.peer && other.streams > 0);
            let used: Vec<_> = of_peer
                .take(self.settings.connections_per_replica)
                .collect();
            assert!(
                held == 0 || used.iter().any(|(used, _)| *used == place),
                "source {place} is one too many for its replica"
            );
            let on_replica = |line: &&Line| self.sources[line.source].peer == source.peer;
            let held = self.lines.values().filter(on_replica).count();
            let most = used.iter().map(|(_, used)| used.streams).max();
            assert!(held <= most.unwrap_or_default(), "{held} on one replica");
        }
    }

    fn check_end(&self, end: End) {
        let at_sink = |line: &Line| matches!(line.stage, Stage::Writing(..));
        assert!(!self.lines.values().any(at_sink), "an end during a write");
        let wanted: u64 = self.wanted.iter().map(|part| part.end - part.start).sum();
        let is_whole = self.kept.len() as u64 == wanted;
        match end {
            End::Whole => assert!(is_whole, "an end with blocks missing"),
            End::Unavailable { holders_asked } => {
                assert!(!is_whole, "unavailable, and every block is there");
                assert_eq!(holders_asked, self.holders.len(), "replicas asked");
            }
        }
    }
}
