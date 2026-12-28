// SPDX-License-Identifier: AGPL-3.0-only
//! Two streams have their data at one moment, and what comes on the first closes
//! the second. The replicas are streams in memory that the test answers by hand.

use std::{
    collections::VecDeque,
    future::{Future, pending},
    sync::{Mutex, PoisonError},
};

use libp2p::{PeerId, identity::Keypair};
use pigeon_proto::block_protocol::{BlockRange, BlockRequest, RANGE_REQUEST_BYTES};
use tokio::task::yield_now;

use super::{DownloadLimits, Object, download, interval, object, stock::Store};
use crate::{
    blocks::{
        BlockSource,
        tests::memory_stream::{MemoryStream, OtherEnd, Then, stream},
    },
    bulk::OpenFailure,
};

/// More turns than the download of a test needs.
const TURNS: usize = 1000;

/// A replica whose streams are there before the download. No other one of it ever
/// opens.
pub(super) struct Prepared {
    peer: PeerId,
    count: usize,
    streams: Mutex<VecDeque<MemoryStream>>,
}

impl Prepared {
    pub(super) fn new<const N: usize>(name: u8) -> (Self, [OtherEnd; N]) {
        let key = Keypair::ed25519_from_bytes([name; 32]).expect("a key");
        let mut streams = VecDeque::new();
        let ends = [(); N].map(|()| {
            let (stream, end) = stream(Vec::new(), Then::Wait);
            streams.push_back(stream);
            end
        });
        let replica = Self {
            peer: key.public().to_peer_id(),
            count: N,
            streams: Mutex::new(streams),
        };
        (replica, ends)
    }
}

impl BlockSource for Prepared {
    type Stream = MemoryStream;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        self.count
    }

    fn open(&self) -> impl Future<Output = Result<MemoryStream, OpenFailure>> + Send {
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        let stream = streams.pop_front();
        async {
            match stream {
                Some(stream) => Ok(stream),
                None => pending().await,
            }
        }
    }
}

/// The ranges that were asked for on a stream so far.
fn asked(end: &OtherEnd) -> Vec<BlockRange> {
    let requests = end.arrived();
    let requests = requests.chunks(RANGE_REQUEST_BYTES);
    requests
        .map(|request| match BlockRequest::decode(request) {
            Ok(BlockRequest::Range(_, range)) => range,
            other => panic!("{other:?} in place of a range"),
        })
        .collect()
}

fn answer(object: &Object, range: BlockRange) -> Vec<u8> {
    object.answer(range.first(), range.count().into())
}

/// Gives the download its turns, until it waits. No time passes.
async fn turns() {
    for _ in 0..20 {
        yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_block_of_a_stream_that_was_closed_at_the_same_moment_never_reaches_the_sink() {
    let object = object(64);
    let one_block = object.answer(48, 1).len();
    for (fault_first, read) in [(true, 0), (false, one_block)] {
        let (bad, [lies, ready]) = Prepared::new(1);
        let (good, [serves]) = Prepared::new(2);
        let (whole, store) = (object.clone(), Store::new());
        let mut sink = store.clone();
        let download = tokio::spawn(async move {
            let (root, limits) = (whole.root(), DownloadLimits::default());
            let sources = [bad, good];
            let wanted = interval(0..64);
            download(root, &whole, &wanted, &sources, &mut sink, &limits).await
        });
        turns().await;
        // A whole range gives the first replica its second stream.
        lies.send(&object.answer(0, 16));
        turns().await;
        let starts = [&lies, &ready].map(|end| asked(end).last().expect("a range").first());
        assert_eq!(starts, [32, 48]);

        // Both have something to read in the same turn of the download.
        let wrong = object.answer(33, 1);
        if fault_first {
            lies.send(&wrong);
            ready.send(&object.answer(48, 1));
        } else {
            ready.send(&object.answer(48, 1));
            lies.send(&wrong);
        }
        turns().await;
        assert!(lies.is_dropped() && ready.is_dropped(), "{fault_first}");
        assert_eq!(ready.read(), read, "bytes of the closed stream");

        // The other replica gives the rest, and the store takes no block twice.
        let mut answered = 0;
        for _ in 0..TURNS {
            for range in asked(&serves).into_iter().skip(answered) {
                serves.send(&answer(&object, range));
                answered += 1;
            }
            yield_now().await;
        }
        assert!(download.is_finished(), "no end after {TURNS} turns");
        let ended = download.await.expect("a download without a panic");
        assert_eq!(ended, Ok(()));
        store.assert_has(&object, 64, 63);
    }
}
