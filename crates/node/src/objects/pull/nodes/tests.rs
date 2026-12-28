// SPDX-License-Identifier: AGPL-3.0-only
//! How often a node is asked for the manifest, when it counts, that no node waits for another
//! one, and when the search ends. What an answer of a real node does is in the tests of the pull.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use libp2p::futures::{AsyncRead, AsyncWrite};
use pigeon_crypto::object_blocks::build::ObjectBuilder;
use pigeon_net::blocks::BlockStream;
use pigeon_proto::object_manifest::BlockSize;
use tokio::time::{Instant, Sleep};

use super::*;
use crate::objects::test_support::{BLOCK, pattern};

const ROOT: ObjectRoot = ObjectRoot::new([0x5a; 32]);

/// The code that says that the manifest follows (ADR 0009 section 2.9).
const FOLLOWS: u8 = 0;

/// A stream that takes every request, says its bytes after a while and then never ends.
struct Said {
    after: Pin<Box<Sleep>>,
    bytes: Vec<u8>,
    _open: Arc<()>,
}

impl BlockStream for Said {
    fn progress(&self) {}
}

impl AsyncRead for Said {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.after.as_mut().poll(cx).is_pending() || self.bytes.is_empty() {
            return Poll::Pending;
        }
        let length = into.len().min(self.bytes.len());
        into[..length].copy_from_slice(&self.bytes[..length]);
        self.bytes.drain(..length);
        Poll::Ready(Ok(length))
    }
}

impl AsyncWrite for Said {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        sent: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(sent.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What a node does when a stream to it is opened.
#[derive(Clone)]
enum Does {
    Refuse(OpenFailure),
    /// It says these bytes after so many seconds, and nothing more.
    Say(u64, Vec<u8>),
}

/// A way to a node that does one thing after the other, and the last one for ever.
struct Way {
    peer: PeerId,
    does: Vec<Does>,
    opens: AtomicUsize,
    /// Each open stream holds one more of it.
    streams: Arc<()>,
}

impl Way {
    fn to(peer: PeerId, does: &[Does]) -> Self {
        Self {
            peer,
            does: does.to_vec(),
            opens: AtomicUsize::new(0),
            streams: Arc::new(()),
        }
    }

    fn opens(&self) -> usize {
        self.opens.load(Ordering::Acquire)
    }

    fn open_streams(&self) -> usize {
        Arc::strong_count(&self.streams) - 1
    }
}

impl BlockSource for Way {
    type Stream = Said;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        3
    }

    fn open(&self) -> impl Future<Output = Result<Said, OpenFailure>> {
        let turn = self.opens.fetch_add(1, Ordering::AcqRel);
        let does = self.does[turn.min(self.does.len() - 1)].clone();
        std::future::ready(match does {
            Does::Refuse(failure) => Err(failure),
            Does::Say(seconds, bytes) => Ok(Said {
                after: Box::pin(sleep(Duration::from_secs(seconds))),
                bytes,
                _open: Arc::clone(&self.streams),
            }),
        })
    }
}

/// The root of an object, and what a node that holds it answers.
fn held() -> (ObjectRoot, Does) {
    let mut builder = ObjectBuilder::new(BlockSize::MIN);
    builder.push(&pattern(BLOCK)).unwrap();
    let (manifest, _) = builder.finish().unwrap();
    let bytes = manifest.manifest().encode();
    let length = u8::try_from(bytes.len()).unwrap();
    let answer = [&[FOLLOWS, length], &bytes[..]].concat();
    (*manifest.object_root(), Does::Say(0, answer))
}

/// Searches `nodes` for the object `root`: whether it found the manifest, and how long it took.
async fn search(tries: &Tries, root: &ObjectRoot, nodes: &[Way]) -> (bool, Duration) {
    let start = Instant::now();
    let limits = DownloadSettings::default();
    let found = tries.manifest(root, nodes, &limits).await;
    let is_found = found.is_some_and(|manifest| manifest.object_root() == root);
    (is_found, start.elapsed())
}

/// The rules are those of a download: three tries, ten seconds apart.
#[tokio::test(start_paused = true)]
async fn a_node_that_may_answer_later_gets_three_tries_and_another_one_no_second() {
    for (failure, opens, asked, is_of_use) in [
        // No connection leads to it now. The blocks are asked for later.
        (OpenFailure::Relayed, 1, 0, true),
        (OpenFailure::Unsupported, 1, 1, false),
        (OpenFailure::ConnectionFull, 3, 0, true),
        (OpenFailure::TimedOut, 3, 1, true),
        (OpenFailure::Failed, 3, 1, true),
    ] {
        let tries = Tries::default();
        let peer = PeerId::random();
        // The second way leads to the same node.
        let nodes = [(); 2].map(|()| Way::to(peer, &[Does::Refuse(failure)]));

        let (is_found, time) = search(&tries, &ROOT, &nodes).await;

        assert!(!is_found);
        assert_eq!(
            [nodes[0].opens(), nodes[1].opens()],
            [opens, 0],
            "{failure:?}"
        );
        assert_eq!(time.as_secs(), 10 * (opens as u64 - 1), "{failure:?}");
        assert_eq!(tries.holders_asked(), asked, "{failure:?}");
        let ways = tries.ways(&nodes);
        assert_eq!(ways.len(), if is_of_use { 2 } else { 0 }, "{failure:?}");
        assert!(ways.iter().all(|way| way.streams() == 3));
    }
}

/// Seven nodes that say the code and then nothing, and one that holds the object, in the last
/// place.
fn one_good_node_behind_seven_that_stall() -> (ObjectRoot, Vec<Way>) {
    let (root, answer) = held();
    let mut nodes: Vec<_> = (0..7)
        .map(|_| Way::to(PeerId::random(), &[Does::Say(0, vec![FOLLOWS])]))
        .collect();
    nodes.push(Way::to(PeerId::random(), &[answer]));
    (root, nodes)
}

#[tokio::test(start_paused = true)]
async fn nodes_that_stall_keep_nobody_from_the_node_that_holds_the_object() {
    let (root, nodes) = one_good_node_behind_seven_that_stall();

    let found = search(&Tries::default(), &root, &nodes).await;

    assert_eq!(found, (true, Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn the_streams_of_the_other_nodes_are_dropped_once_one_gave_the_manifest() {
    let (root, nodes) = one_good_node_behind_seven_that_stall();

    let (is_found, _) = search(&Tries::default(), &root, &nodes).await;

    assert!(is_found);
    for node in &nodes {
        assert_eq!((node.opens(), node.open_streams()), (1, 0));
    }
}

/// The pause of one node is no pause of another one, and neither is its answer.
#[tokio::test(start_paused = true)]
async fn a_node_gets_its_second_try_while_another_one_stalls() {
    let (root, answer) = held();
    let nodes = [
        Way::to(PeerId::random(), &[Does::Say(0, vec![FOLLOWS])]),
        Way::to(
            PeerId::random(),
            &[Does::Refuse(OpenFailure::Failed), answer],
        ),
    ];

    let found = search(&Tries::default(), &root, &nodes).await;

    assert_eq!(found, (true, Duration::from_secs(10)));
}

/// The code comes nine seconds after the request and the manifest never, so three tries of a
/// node with their pauses would take 137 seconds.
#[tokio::test(start_paused = true)]
async fn the_search_gives_up_after_two_minutes() {
    let tries = Tries::default();
    let nodes: Vec<_> = (0..8)
        .map(|_| Way::to(PeerId::random(), &[Does::Say(9, vec![FOLLOWS])]))
        .collect();

    let found = search(&tries, &ROOT, &nodes).await;

    assert_eq!(found, (false, Duration::from_secs(120)));
    assert_eq!(tries.holders_asked(), 8);
    for node in &nodes {
        assert_eq!((node.opens(), node.open_streams()), (3, 0));
    }
}
