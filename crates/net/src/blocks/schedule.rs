// SPDX-License-Identifier: AGPL-3.0-only
//! Which replica is asked for which blocks (ADR 0009 section 2.9). One state
//! machine without a stream and without a clock: what happened and the time go
//! in, orders come out. The time counts from the start of the download.
//!
//! - A block belongs to at most one stream at a time, and is asked for again only
//!   when it did not come.
//! - The time that the sink takes is not the time of a replica.
//! - Streams that open count as streams under each of the three caps: those of
//!   the download, of the replica and of the source.
//! - A failed try is a stream that ended without a whole range. Streams that were
//!   open side by side and fail one after the other are one failed try.
//! - It always ends: with every block, or when no replica is left, or when no
//!   block came for the time to give up and every replica had a try since.
//!
//! Every function that matches a [`Stage`] lists all of them.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    ops::Range,
    time::Duration,
};

use libp2p::PeerId;
use pigeon_proto::{
    block_protocol::{BlockRange, MAX_RANGE_BYTES},
    object_manifest::ObjectManifest,
};

use super::{
    error::AskError,
    limits::{DownloadLimits, DownloadSettings},
};
use crate::bulk::OpenFailure;

/// Why the wanted blocks are not blocks to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WantedError {
    /// No interval, or one without a block.
    Empty,
    /// An interval starts before the end of the one in front of it.
    Order,
    /// An interval ends after the last block of the object.
    PastObject,
}

impl fmt::Display for WantedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "no block is wanted, or an interval of the wanted blocks is empty",
            Self::Order => "the intervals of the wanted blocks overlap or are not in order",
            Self::PastObject => "the wanted blocks end after the last block",
        })
    }
}

impl std::error::Error for WantedError {}

/// What the schedule knows of a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Source {
    pub(super) peer: PeerId,
    /// The streams that it carries at once.
    pub(super) streams: usize,
}

/// One stream of a download, from the order to open it until its end. A number
/// is never used twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct StreamId(pub(super) u64);

/// What happened.
#[derive(Debug)]
pub(super) enum Event {
    /// The download starts, or the time of [`Schedule::next_time`] is there.
    Time,
    /// The stream is open.
    Opened(StreamId),
    /// The stream could not be opened, and is gone.
    OpenFailed(StreamId, OpenFailure),
    /// The next block of the range came and passed its check.
    Verified(StreamId),
    /// The sink has that block. The stream reads the next one, unless an order
    /// says something else.
    Kept(StreamId),
    /// The answer ended before the range was whole, and the stream is gone.
    AskFailed(StreamId, AskError),
}

/// What the download has to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Order {
    /// Open a stream on the source with this place in the list.
    Open { stream: StreamId, source: usize },
    /// Ask for this range on an open stream that has no range.
    Ask { stream: StreamId, range: BlockRange },
    /// Drop the stream. Never while the sink takes a block of it.
    Close(StreamId),
    /// Drop every stream: the download is over. The last order, and never while
    /// the sink takes a block.
    End(End),
}

/// How a download ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// The sink has every wanted block.
    Whole,
    /// No replica can give the rest.
    Unavailable {
        /// The replicas that had a try. A refusal of this end, before anything
        /// was sent, is no try.
        holders_asked: usize,
    },
}

/// Checks that `wanted` is a list of blocks of an object with `block_count`.
fn check_wanted(wanted: &[Range<u64>], block_count: u64) -> Result<(), WantedError> {
    if wanted.is_empty() {
        return Err(WantedError::Empty);
    }
    let mut end_before = 0;
    for interval in wanted {
        if interval.is_empty() {
            return Err(WantedError::Empty);
        }
        if interval.start < end_before {
            return Err(WantedError::Order);
        }
        if interval.end > block_count {
            return Err(WantedError::PastObject);
        }
        end_before = interval.end;
    }
    Ok(())
}

/// How many streams a replica may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Allowance {
    /// Until its first whole range, and after a failed try or a cut.
    One,
    /// As many as a source of it carries.
    All,
}

/// The sources of one peer, and how they did so far.
#[derive(Debug)]
struct Replica {
    peer: PeerId,
    /// The places of its sources in the list, each with the streams it carries.
    sources: Vec<(usize, usize)>,
    may_have: Allowance,
    /// It gets nothing more for this object.
    is_out: bool,
    /// Failed tries since its last block.
    failed_tries: u32,
    /// The first stream that was ordered after the last failed try. An earlier one
    /// that fails too belongs to that try.
    next_try: StreamId,
    paused_until: Duration,
    /// One of its streams ended since the last block of the download.
    had_try: bool,
    /// It counts in [`End::Unavailable`].
    was_asked: bool,
}

impl Replica {
    const fn new(peer: PeerId) -> Self {
        Self {
            peer,
            sources: Vec::new(),
            may_have: Allowance::One,
            is_out: false,
            failed_tries: 0,
            next_try: StreamId(0),
            paused_until: Duration::ZERO,
            had_try: false,
            was_asked: false,
        }
    }

    /// The streams that it may have now: as many as one of its sources carries,
    /// also when it has two.
    fn allowance(&self) -> usize {
        let carried = self.sources.iter().map(|(_, streams)| *streams).max();
        let carried = carried.unwrap_or_default();
        match self.may_have {
            Allowance::One => carried.min(1),
            Allowance::All => carried,
        }
    }
}

/// Where a stream stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    Opening {
        since: Duration,
    },
    /// Open, without a range. No stream stays so after an event.
    Idle,
    /// It waits for the next block of `rest`.
    Answering {
        rest: Range<u64>,
        /// When the range was asked for, later by the time that the sink took.
        since: Duration,
        has_block: bool,
    },
    /// A block is at the sink, and `rest` comes after it.
    Writing {
        rest: Range<u64>,
        since: Duration,
        write_since: Duration,
    },
}

impl Stage {
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn is_opening(&self) -> bool {
        match self {
            Self::Opening { .. } => true,
            Self::Idle | Self::Answering { .. } | Self::Writing { .. } => false,
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    const fn is_writing(&self) -> bool {
        match self {
            Self::Writing { .. } => true,
            Self::Opening { .. } | Self::Idle | Self::Answering { .. } => false,
        }
    }

    /// The blocks that wait again when the stream goes now.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn into_rest(self) -> Option<Range<u64>> {
        match self {
            Self::Answering { rest, .. } | Self::Writing { rest, .. } => Some(rest),
            Self::Opening { .. } | Self::Idle => None,
        }
    }
}

#[derive(Debug)]
struct Stream {
    /// The place of its source in the list.
    source: usize,
    replica: usize,
    /// It carried a whole range, so its end is no failed try.
    has_served: bool,
    stage: Stage,
}

/// The state of one download.
#[derive(Debug)]
pub(super) struct Schedule {
    limits: DownloadSettings,
    /// The most blocks of a range, at the block size of the object.
    range_blocks: u8,
    /// The blocks that no stream has. What came back is in front.
    waiting: VecDeque<Range<u64>>,
    replicas: Vec<Replica>,
    streams: BTreeMap<StreamId, Stream>,
    next_stream: StreamId,
    now: Duration,
    /// The start, the last block, or the end of the last write.
    last_block: Duration,
    ended: bool,
}

impl Schedule {
    /// The schedule for the `wanted` blocks of the object of `manifest`. Of the
    /// `sources` of one peer that carry a stream only the first ones are used, as
    /// many as `limits` has connections for a replica.
    pub(super) fn new(
        limits: &DownloadLimits,
        manifest: &ObjectManifest,
        wanted: &[Range<u64>],
        sources: &[Source],
    ) -> Result<Self, WantedError> {
        check_wanted(wanted, manifest.block_count())?;
        let limits = *limits.settings();
        let most_blocks = MAX_RANGE_BYTES / manifest.block_size().bytes();
        let most_blocks = u8::try_from(most_blocks).unwrap_or(u8::MAX);
        let mut replicas: Vec<Replica> = Vec::new();
        for (place, source) in sources.iter().enumerate() {
            if source.streams == 0 {
                continue;
            }
            let known = replicas.iter().position(|one| one.peer == source.peer);
            let known = known.unwrap_or_else(|| {
                replicas.push(Replica::new(source.peer));
                replicas.len() - 1
            });
            let used = &mut replicas[known].sources;
            if used.len() < limits.connections_per_replica {
                used.push((place, source.streams));
            }
        }
        Ok(Self {
            limits,
            range_blocks: limits.range_blocks.min(most_blocks),
            waiting: wanted.iter().cloned().collect(),
            replicas,
            streams: BTreeMap::new(),
            next_stream: StreamId(0),
            now: Duration::ZERO,
            last_block: Duration::ZERO,
            ended: false,
        })
    }

    /// Takes one event at the time `now` and says what to do, in this order. The
    /// first event is [`Event::Time`] at 0. An event of a stream that is gone
    /// changes nothing.
    pub(super) fn on(&mut self, event: Event, now: Duration) -> Vec<Order> {
        if self.ended {
            return Vec::new();
        }
        self.now = now;
        self.happens(event);
        let mut orders = Vec::new();
        self.give_up_opening(&mut orders);
        if let Some(end) = self.end() {
            self.ended = true;
            return vec![Order::End(end)];
        }
        self.close_the_out(&mut orders);
        self.give_pieces(&mut orders);
        self.cut_a_slow_range(&mut orders);
        self.open_streams(&mut orders);
        orders
    }

    /// The next time that changes something without another event, always after
    /// the time of the last event. The caller sends [`Event::Time`] then.
    pub(super) fn next_time(&self) -> Option<Duration> {
        if self.ended {
            return None;
        }
        let pauses = self.live().map(|replica| replica.paused_until);
        let streams = self.streams.values();
        let limits = streams.filter_map(|stream| self.time_limit(&stream.stage));
        let give_up = self.last_block + self.limits.give_up_after;
        let times = pauses.chain(limits).chain([give_up]);
        times.filter(|time| *time > self.now).min()
    }

    /// When a stream at `stage` may be closed although it did not end: a range is
    /// cut only with a block of it there.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn time_limit(&self, stage: &Stage) -> Option<Duration> {
        match stage {
            Stage::Opening { since } => Some(*since + self.limits.give_up_after),
            Stage::Answering {
                since,
                has_block: true,
                ..
            } => Some(*since + self.limits.timeouts.block()),
            Stage::Answering {
                has_block: false, ..
            }
            | Stage::Idle
            | Stage::Writing { .. } => None,
        }
    }

    fn live(&self) -> impl Iterator<Item = &Replica> {
        self.replicas.iter().filter(|replica| !replica.is_out)
    }

    /// Changes the state of the one stream that the event is about, and of its
    /// replica.
    fn happens(&mut self, event: Event) {
        match event {
            Event::Time => {}
            Event::Opened(id) => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.stage = Stage::Idle;
                    self.replicas[stream.replica].was_asked = true;
                }
            }
            Event::OpenFailed(id, failure) => {
                if let Some(stream) = self.remove(id) {
                    self.open_failed(id, &stream, failure);
                }
            }
            Event::Verified(id) => self.verified(id),
            Event::Kept(id) => self.kept(id),
            Event::AskFailed(id, error) => {
                if let Some(stream) = self.remove(id) {
                    self.ask_failed(id, &stream, &error);
                }
            }
        }
    }

    /// Forgets a stream. What it did not deliver waits again, in front.
    fn remove(&mut self, id: StreamId) -> Option<Stream> {
        let mut stream = self.streams.remove(&id)?;
        let stage = std::mem::replace(&mut stream.stage, Stage::Idle);
        if let Some(rest) = stage.into_rest() {
            self.waiting.push_front(rest);
        }
        Some(stream)
    }

    fn open_failed(&mut self, id: StreamId, stream: &Stream, failure: OpenFailure) {
        let replica = &mut self.replicas[stream.replica];
        replica.had_try = true;
        match failure {
            OpenFailure::Relayed => replica.is_out = true,
            OpenFailure::ConnectionFull => {
                replica.paused_until = self.now + self.limits.retry_pause;
            }
            OpenFailure::Unsupported => {
                replica.was_asked = true;
                replica.is_out = true;
            }
            OpenFailure::TimedOut | OpenFailure::Failed => {
                replica.was_asked = true;
                self.failed_try(id, stream.replica);
            }
        }
    }

    fn ask_failed(&mut self, id: StreamId, stream: &Stream, error: &AskError) {
        let replica = &mut self.replicas[stream.replica];
        replica.had_try = true;
        match error {
            AskError::Unavailable | AskError::Fault(_) => replica.is_out = true,
            // The normal end of a path that did its work (ADR 0040 section 2.9).
            AskError::Busy { ended: true } | AskError::TimedOut | AskError::Interrupted(_)
                if stream.has_served => {}
            AskError::Busy { .. }
            | AskError::TimedOut
            | AskError::Interrupted(_)
            | AskError::Range(_) => self.failed_try(id, stream.replica),
        }
    }

    /// Counts a failed try, unless the stream was ordered before the last one was
    /// counted: one outage ends every stream that is open beside another.
    fn failed_try(&mut self, id: StreamId, replica: usize) {
        let replica = &mut self.replicas[replica];
        if id >= replica.next_try {
            replica.next_try = self.next_stream;
            replica.failed_tries += 1;
            if replica.failed_tries >= self.limits.retry_limit {
                replica.is_out = true;
            }
        }
        replica.may_have = Allowance::One;
        replica.paused_until = self.now + self.limits.retry_pause;
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn verified(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        match &stream.stage {
            Stage::Answering { rest, since, .. } => {
                stream.stage = Stage::Writing {
                    rest: rest.start + 1..rest.end,
                    since: *since,
                    write_since: self.now,
                };
            }
            Stage::Opening { .. } | Stage::Idle | Stage::Writing { .. } => return,
        }
        self.replicas[stream.replica].failed_tries = 0;
        self.last_block = self.now;
        for replica in &mut self.replicas {
            replica.had_try = false;
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn kept(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        match &stream.stage {
            Stage::Writing { rest, .. } if rest.is_empty() => {
                stream.stage = Stage::Idle;
                stream.has_served = true;
                self.replicas[stream.replica].may_have = Allowance::All;
            }
            Stage::Writing {
                rest,
                since,
                write_since,
            } => {
                stream.stage = Stage::Answering {
                    rest: rest.clone(),
                    since: *since + self.now.saturating_sub(*write_since),
                    has_block: true,
                };
            }
            Stage::Opening { .. } | Stage::Idle | Stage::Answering { .. } => return,
        }
        self.last_block = self.now;
    }

    /// Ends the streams that did not open in the time to give up, so a source that
    /// never answers holds no download.
    fn give_up_opening(&mut self, orders: &mut Vec<Order>) {
        let is_due = |stage: &Stage| {
            stage.is_opening() && self.time_limit(stage).is_some_and(|end| end <= self.now)
        };
        for id in self.streams_where(|stream| is_due(&stream.stage)) {
            if let Some(stream) = self.remove(id) {
                self.open_failed(id, &stream, OpenFailure::TimedOut);
                orders.push(Order::Close(id));
            }
        }
    }

    /// How the download ends, if it ends now. Never during a write.
    fn end(&self) -> Option<End> {
        let mut stages = self.streams.values().map(|stream| &stream.stage);
        if stages.clone().any(Stage::is_writing) {
            return None;
        }
        if self.waiting.is_empty() && stages.all(|stage| stage.clone().into_rest().is_none()) {
            return Some(End::Whole);
        }
        let is_late = self.now >= self.last_block + self.limits.give_up_after;
        let is_over = self.live().all(|replica| is_late && replica.had_try);
        let asked = self.replicas.iter().filter(|replica| replica.was_asked);
        is_over.then(|| End::Unavailable {
            holders_asked: asked.count(),
        })
    }

    /// Closes the streams of the replicas that are out, but for those whose block
    /// is at the sink.
    fn close_the_out(&mut self, orders: &mut Vec<Order>) {
        let is_over =
            |stream: &Stream| self.replicas[stream.replica].is_out && !stream.stage.is_writing();
        let over = self.streams_where(is_over);
        self.close(over, orders);
    }

    fn close(&mut self, streams: Vec<StreamId>, orders: &mut Vec<Order>) {
        for id in streams {
            self.remove(id);
            orders.push(Order::Close(id));
        }
    }

    fn streams_where(&self, is_meant: impl Fn(&Stream) -> bool) -> Vec<StreamId> {
        let streams = self.streams.iter();
        let meant = streams.filter(|(_, stream)| is_meant(stream));
        meant.map(|(id, _)| *id).collect()
    }

    /// Gives each stream without a range the next piece, or closes it.
    fn give_pieces(&mut self, orders: &mut Vec<Order>) {
        for id in self.streams_where(|stream| stream.stage == Stage::Idle) {
            let Some(range) = self.take_piece() else {
                self.close(vec![id], orders);
                continue;
            };
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.stage = Stage::Answering {
                    rest: range.first()..range.end(),
                    since: self.now,
                    has_block: false,
                };
            }
            orders.push(Order::Ask { stream: id, range });
        }
    }

    /// Cuts the next range from the front of what waits.
    fn take_piece(&mut self) -> Option<BlockRange> {
        let interval = self.waiting.front_mut()?;
        let blocks = u8::try_from(interval.end - interval.start).unwrap_or(u8::MAX);
        let range = BlockRange::new(interval.start, blocks.min(self.range_blocks)).ok()?;
        interval.start = range.end();
        if interval.is_empty() {
            self.waiting.pop_front();
        }
        Some(range)
    }

    /// When nothing waits, takes the longest range that is due from its replica
    /// and gives the rest to another one that is free and had no failed try.
    fn cut_a_slow_range(&mut self, orders: &mut Vec<Order>) {
        if !self.waiting.is_empty() {
            return;
        }
        let mut due: Vec<_> = self
            .streams
            .iter()
            .filter(|(_, stream)| !stream.stage.is_opening())
            .filter_map(|(id, stream)| Some((self.time_limit(&stream.stage)?, *id, stream.replica)))
            .filter(|(limit, ..)| *limit <= self.now)
            .collect();
        due.sort_unstable();
        let cut = due.into_iter().find_map(|(_, id, slow)| {
            let is_other = |place, replica: &Replica| place != slow && replica.failed_tries == 0;
            Some((id, slow, self.next_source(is_other)?))
        });
        let Some((id, slow, free)) = cut else {
            return;
        };
        // A stream of the slow replica that opens now would take the rest back.
        let opening = self.streams_where(|one| one.replica == slow && one.stage.is_opening());
        self.close(vec![id], orders);
        self.close(opening, orders);
        self.replicas[slow].may_have = Allowance::One;
        if self.opening() == 0 {
            self.open(free, orders);
        }
    }

    /// Opens streams while a piece waits that no opening stream is for.
    fn open_streams(&mut self, orders: &mut Vec<Order>) {
        for _ in self.streams.len()..self.limits.streams_in_all {
            if !self.has_more_pieces_than(self.opening()) {
                return;
            }
            let Some(source) = self.next_source(|_, _| true) else {
                return;
            };
            self.open(source, orders);
        }
    }

    fn opening(&self) -> usize {
        let streams = self.streams.values();
        streams.filter(|stream| stream.stage.is_opening()).count()
    }

    /// Whether more than `count` pieces wait. It looks at no more intervals than
    /// that: a download may have very many.
    fn has_more_pieces_than(&self, count: usize) -> bool {
        let mut pieces = 0;
        self.waiting.iter().any(|interval| {
            let blocks = interval.end - interval.start;
            pieces += blocks.div_ceil(self.range_blocks.into());
            pieces > count as u64
        })
    }

    /// The replica and the source for the next stream: of the replicas that
    /// `is_meant` takes and that have room, the one with the fewest failed tries,
    /// then with the fewest streams, then the first one.
    fn next_source(&self, is_meant: impl Fn(usize, &Replica) -> bool) -> Option<(usize, usize)> {
        let held = |place| {
            let streams = self.streams.values();
            streams.filter(|stream| stream.replica == place).count()
        };
        let on_source = |place| {
            let streams = self.streams.values();
            streams.filter(|stream| stream.source == place).count()
        };
        let (place, replica) = self
            .replicas
            .iter()
            .enumerate()
            .filter(|(place, replica)| !replica.is_out && is_meant(*place, replica))
            .filter(|(_, replica)| replica.paused_until <= self.now)
            .filter(|(place, replica)| held(*place) < replica.allowance())
            .min_by_key(|(place, replica)| (replica.failed_tries, held(*place)))?;
        let with_room = replica
            .sources
            .iter()
            .filter(|(source, streams)| on_source(*source) < *streams);
        let (source, _) = with_room.min_by_key(|(source, _)| on_source(*source))?;
        Some((place, *source))
    }

    fn open(&mut self, (replica, source): (usize, usize), orders: &mut Vec<Order>) {
        let stream = self.next_stream;
        self.next_stream = StreamId(stream.0 + 1);
        let opening = Stream {
            source,
            replica,
            has_served: false,
            stage: Stage::Opening { since: self.now },
        };
        self.streams.insert(stream, opening);
        orders.push(Order::Open { stream, source });
    }
}
