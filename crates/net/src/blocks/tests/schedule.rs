// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the schedule of a download (ADR 0009 section 2.9). There is
//! no stream and no clock: a [`Plan`] gives single events at chosen times, a
//! [`world::World`] plays whole downloads.

mod choice;
mod cut;
mod give_up;
mod pieces;
mod random;
mod rows;
mod world;

use std::{num::NonZeroU64, ops::Range, time::Duration};

use libp2p::{PeerId, identity::Keypair};
use pigeon_proto::object_manifest::{BlockSize, OBJECT_HASH_BYTES, ObjectManifest, TreeRoot};

use super::{
    super::{
        AskError, DownloadLimits, DownloadSettings,
        schedule::{End, Event, Order, Schedule, Source, StreamId},
    },
    interval, just_before,
};

const START: Duration = Duration::ZERO;

const fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

fn peer(name: u8) -> PeerId {
    let key = Keypair::ed25519_from_bytes([name; 32]).expect("a key");
    key.public().to_peer_id()
}

/// One connection for `streams` streams to each of `count` replicas.
fn replicas(count: u8, streams: usize) -> Vec<Source> {
    let source = |name| Source {
        peer: peer(name),
        streams,
    };
    (1..=count).map(source).collect()
}

/// An object of `blocks` whole blocks of `2^block_size_log2` bytes.
fn object(block_size_log2: u8, blocks: u64) -> ObjectManifest {
    let block_size = BlockSize::from_log2(block_size_log2).expect("a block size");
    let len = NonZeroU64::new(blocks * block_size.bytes()).expect("a length");
    ObjectManifest::new(block_size, len, TreeRoot::new([7; OBJECT_HASH_BYTES]))
}

fn limits(settings: DownloadSettings) -> DownloadLimits {
    DownloadLimits::new(settings).expect("limits in their ranges")
}

fn unavailable(holders_asked: usize) -> Vec<Order> {
    vec![Order::End(End::Unavailable { holders_asked })]
}

/// The sources of the streams to open, in the order of the orders.
fn sources_of(orders: &[Order]) -> Vec<usize> {
    let sources = orders.iter().filter_map(|order| match order {
        Order::Open { source, .. } => Some(*source),
        _ => None,
    });
    sources.collect()
}

/// The new streams, which have to be on exactly these sources.
#[track_caller]
fn opens<const N: usize>(orders: &[Order], sources: [usize; N]) -> [StreamId; N] {
    assert_eq!(sources_of(orders), sources, "sources in {orders:?}");
    let streams = orders.iter().filter_map(|order| match order {
        Order::Open { stream, .. } => Some(*stream),
        _ => None,
    });
    let streams: Vec<_> = streams.collect();
    streams.try_into().expect("one stream for each source")
}

/// The streams that get a range, with its blocks.
fn asks(orders: &[Order]) -> Vec<(StreamId, Range<u64>)> {
    let asks = orders.iter().filter_map(|order| match order {
        Order::Ask { stream, range } => Some((*stream, range.first()..range.end())),
        _ => None,
    });
    asks.collect()
}

/// The streams to drop, in the order of their numbers.
fn closes(orders: &[Order]) -> Vec<StreamId> {
    let closes = orders.iter().filter_map(|order| match order {
        Order::Close(stream) => Some(*stream),
        _ => None,
    });
    let mut closes: Vec<_> = closes.collect();
    closes.sort();
    closes
}

/// A schedule for a whole object in blocks of 64 KiB, which gets its events from
/// the test.
struct Plan(Schedule);

impl Plan {
    /// Starts at 0 and gives the first orders.
    fn start(blocks: u64, sources: &[Source], settings: DownloadSettings) -> (Self, Vec<Order>) {
        let object = object(16, blocks);
        let schedule = Schedule::new(&limits(settings), &object, &interval(0..blocks), sources);
        let mut plan = Self(schedule.expect("a schedule"));
        let orders = plan.time(START);
        (plan, orders)
    }

    /// Nothing but the time.
    fn time(&mut self, now: Duration) -> Vec<Order> {
        self.0.on(Event::Time, now)
    }

    fn opened(&mut self, now: Duration, stream: StreamId) -> Vec<Order> {
        self.0.on(Event::Opened(stream), now)
    }

    /// `count` blocks come and are kept. Gives every order on the way.
    fn blocks(&mut self, now: Duration, stream: StreamId, count: usize) -> Vec<Order> {
        let mut orders = Vec::new();
        for _ in 0..count {
            orders.extend(self.0.on(Event::Verified(stream), now));
            orders.extend(self.0.on(Event::Kept(stream), now));
        }
        orders
    }

    fn fails(&mut self, now: Duration, stream: StreamId, error: AskError) -> Vec<Order> {
        self.0.on(Event::AskFailed(stream, error), now)
    }
}
