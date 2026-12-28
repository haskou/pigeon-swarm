// SPDX-License-Identifier: AGPL-3.0-only
//! A download from a node that only a forwarder reaches (ADR 0040), over streams in
//! memory: both ends, the frames and the joiner are the ones of the product, and the
//! test plays a forwarder that can be hostile.

use std::{
    collections::HashMap,
    future::{Future, ready},
    io, iter,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncWrite},
    identity::Keypair,
};
use pigeon_net::{
    blocks::{BlockStream, DownloadError, DownloadLimits, download, serve},
    bulk::OpenFailure,
    forwarding::{
        ForwardedSource, ForwarderHops, ForwardingLimits, ForwardingSettings, InnerEnd, JoinLimits,
        OwnPaths, PathJudge, PathMeter, PathNetwork, answer_hop, ask_hop, join, read_hop,
    },
};
use pigeon_node::objects::Checked;
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind, InnerProtocol};

use super::{
    OBJECT_BYTES, holder as holds,
    holder::{Change, Holder, Kept, Shelf},
    object,
    pipe::{Pipe, pipe},
};

const HANDSHAKE: Duration = Duration::from_secs(5);
const REQUESTER: u8 = 1;
const TARGET: u8 = 2;
/// The forwarders are the peers from here on.
const FORWARDERS: u8 = 10;

pub(super) fn key(name: u8) -> Keypair {
    Keypair::ed25519_from_bytes([name; 32]).expect("a key")
}

pub(super) fn peer(name: u8) -> PeerId {
    key(name).public().to_peer_id()
}

/// The gate of an end that takes one peer.
#[derive(Clone, Copy)]
pub(super) struct Only(pub(super) PeerId);

impl PathJudge for Only {
    fn admits_key(&self, _: &PeerId) -> bool {
        true
    }

    fn admits(&self, peer: &PeerId, proof: Option<&[u8; 9]>) -> bool {
        *peer == self.0 && proof.is_none()
    }
}

/// The end of the peer `name` in the inner channel of a private network.
pub(super) fn inner(name: u8) -> InnerEnd {
    InnerEnd::new(&key(name), None, HANDSHAKE).expect("a certificate")
}

pub(super) fn limits() -> ForwardingLimits {
    let settings = ForwardingSettings::of(PathNetwork::Private, 4);
    ForwardingLimits::new(settings, HANDSHAKE, 4).expect("the defaults")
}

/// The target: it takes a path like a node does and serves its object on it.
pub(super) async fn take_path<S: BlockStream + 'static>(mut path: S, shelf: Shelf) {
    let Ok(frame) = read_hop(&mut path, HANDSHAKE).await else {
        return;
    };
    let named = PeerId::from_bytes(&frame.peer).expect("a peer");
    if answer_hop(&mut path, HopCode::Ok).await.is_err() {
        return;
    }
    let channel = inner(TARGET)
        .accept(path, &named, InnerProtocol::Blocks, &Only(peer(REQUESTER)))
        .await;
    if let Ok(channel) = channel {
        let _ = serve(channel, &shelf).await;
    }
}

/// What a forwarder does with the paths that it is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Does {
    /// It carries at most this many bytes on each path.
    Carries(u64),
    /// It answers that it does not forward.
    Refuses,
    /// It changes the byte at this place of what the target sends.
    Changes(usize),
    /// It names another peer as the requester.
    Swaps,
}

/// The honest forwarder: more bytes on a path than the object has.
const CARRIES: Does = Does::Carries(64 << 20);

/// Counts what a forwarder passes on.
struct Meter(Arc<AtomicU64>);

impl PathMeter for Meter {
    fn take(&mut self, wanted: u64) -> u64 {
        wanted
    }

    fn passed_on(&mut self, bytes: u64) {
        self.0.fetch_add(bytes, Ordering::AcqRel);
    }
}

/// A stream whose reader gets one changed byte.
struct Changed {
    stream: Pipe,
    left: Option<usize>,
}

impl BlockStream for Changed {
    fn progress(&self) {
        self.stream.progress();
    }
}

impl AsyncRead for Changed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let read = ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        if let Some(left) = self.left {
            if left < read {
                buf[left] ^= 1;
            }
            self.left = left.checked_sub(read);
        }
        Poll::Ready(Ok(read))
    }
}

impl AsyncWrite for Changed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_close(cx)
    }
}

/// The connections of the requester to its forwarders, and the target behind them.
struct Hops {
    forwarders: HashMap<PeerId, (Does, Arc<AtomicUsize>)>,
    target: Arc<Holder>,
    passed_on: Arc<AtomicU64>,
}

impl ForwarderHops for Hops {
    type Stream = Pipe;

    fn open(&self, forwarder: PeerId) -> impl Future<Output = Result<Pipe, OpenFailure>> + Send {
        let (does, asked) = &self.forwarders[&forwarder];
        asked.fetch_add(1, Ordering::AcqRel);
        let (near, first) = pipe();
        let object = Shelf(Arc::clone(&self.target));
        let meter = Meter(Arc::clone(&self.passed_on));
        tokio::spawn(forward(first, *does, object, meter));
        ready(Ok(near))
    }
}

/// One path at a forwarder: both frames, then the bytes.
async fn forward(mut first: Pipe, does: Does, shelf: Shelf, mut meter: Meter) {
    let Ok(request) = read_hop(&mut first, HANDSHAKE).await else {
        return;
    };
    if does == Does::Refuses || request.peer != *peer(TARGET).to_bytes() {
        let _ = answer_hop(&mut first, HopCode::ForwardingOff).await;
        return;
    }
    let (mut second, far) = pipe();
    tokio::spawn(take_path(far, shelf));
    let named = if does == Does::Swaps {
        FORWARDERS
    } else {
        REQUESTER
    };
    let delivery = HopFrame {
        kind: HopKind::Delivery,
        peer: peer(named).to_bytes().try_into().expect("38 bytes"),
        ..request
    };
    if !matches!(
        ask_hop(&mut second, &delivery, HANDSHAKE).await,
        Ok(HopCode::Ok)
    ) {
        return;
    }
    if answer_hop(&mut first, HopCode::Ok).await.is_err() {
        return;
    }
    let mut limits = JoinLimits {
        bytes: 64 << 20,
        life: Duration::from_secs(600),
        idle: Duration::from_secs(30),
    };
    if let Does::Carries(bytes) = does {
        limits.bytes = bytes;
    }
    let left = match does {
        Does::Changes(place) => Some(place),
        _ => None,
    };
    let second = Changed {
        stream: second,
        left,
    };
    let _ = join(first, second, &limits, &mut meter).await;
}

/// How a download through forwarders went.
struct Outcome {
    ended: Result<(), DownloadError<std::convert::Infallible>>,
    kept: Kept,
    /// How often each forwarder was asked.
    asked: Vec<usize>,
    passed_on: u64,
}

impl Outcome {
    fn is_whole(&self) -> bool {
        self.ended == Ok(()) && self.kept.object() == object()
    }

    fn is_unavailable(&self) -> bool {
        matches!(self.ended, Err(DownloadError::Unavailable(_)))
    }
}

/// Downloads the object of `target` through `forwarders`.
async fn fetch(target: Holder, forwarders: &[Does]) -> Outcome {
    let manifest = holds().manifest().clone();
    let target = Arc::new(target);
    let passed_on = Arc::new(AtomicU64::new(0));
    let asked: Vec<_> = forwarders.iter().map(|_| Arc::default()).collect();
    let peers: Vec<_> = (FORWARDERS..).map(peer).take(forwarders.len()).collect();
    let ways = forwarders.iter().copied().zip(asked.iter().map(Arc::clone));
    let hops = Hops {
        forwarders: peers.iter().copied().zip(ways).collect(),
        target,
        passed_on: Arc::clone(&passed_on),
    };
    let source = ForwardedSource::new(
        peer(TARGET),
        peers,
        hops,
        inner(REQUESTER),
        Only(peer(TARGET)),
        OwnPaths::default(),
        &limits(),
    );
    let mut kept = Kept::default();
    let whole = Vec::from_iter(iter::once(0..manifest.manifest().block_count()));
    let ended = download(
        manifest.object_root(),
        &Checked(manifest.clone()),
        &whole,
        &[source],
        &mut kept,
        &DownloadLimits::default(),
    )
    .await;
    Outcome {
        ended,
        kept,
        asked: asked
            .iter()
            .map(|asked: &Arc<AtomicUsize>| asked.load(Ordering::Acquire))
            .collect(),
        passed_on: passed_on.load(Ordering::Acquire),
    }
}

#[tokio::test(start_paused = true)]
async fn an_object_comes_byte_equal_through_a_forwarder_that_counts_it() {
    let outcome = fetch(holds(), &[CARRIES]).await;
    assert!(outcome.is_whole(), "{:?}", outcome.ended);
    // At least the object, and no more than TLS and the proofs add.
    let object = OBJECT_BYTES as u64;
    let range = object..object + object / 20;
    assert!(range.contains(&outcome.passed_on), "{}", outcome.passed_on);
}

/// A path ends after its bytes. It brought a whole range, so the same forwarder
/// carries the next one.
#[tokio::test(start_paused = true)]
async fn a_transfer_goes_on_over_several_paths_of_one_forwarder() {
    // One range of 1 MiB fits on a path, and what came of the next one is kept.
    let outcome = fetch(holds(), &[Does::Carries(1_200_000)]).await;
    assert!(outcome.is_whole(), "{:?}", outcome.ended);
    assert_eq!(outcome.asked, [3]);
}

#[tokio::test(start_paused = true)]
async fn an_object_is_unavailable_when_no_forwarder_is_left() {
    // The last one ends each path before the first range is whole.
    for forwarders in [
        &[Does::Refuses][..],
        &[Does::Refuses, Does::Swaps],
        &[Does::Carries(500_000)],
    ] {
        let outcome = fetch(holds(), forwarders).await;
        assert!(outcome.is_unavailable(), "{:?}", outcome.ended);
        let once = vec![1; forwarders.len()];
        assert_eq!(outcome.asked, once, "each one is asked once");
    }
}

/// The channel shows a changed byte before the block protocol sees it, so the
/// target stays and the next forwarder brings the rest.
#[tokio::test(start_paused = true)]
async fn a_forwarder_that_changes_a_byte_or_cuts_a_path_is_out_and_the_next_one_goes_on() {
    for hostile in [
        Does::Changes(700_000),
        Does::Changes(10),
        Does::Carries(500_000),
        Does::Swaps,
        Does::Refuses,
    ] {
        let outcome = fetch(holds(), &[hostile, CARRIES]).await;
        assert!(outcome.is_whole(), "{hostile:?}: {:?}", outcome.ended);
        assert_eq!(outcome.asked[0], 1, "{hostile:?}");
    }
}

/// A block that does not verify is the fault of the target, so no other forwarder
/// is asked for it.
#[tokio::test(start_paused = true)]
async fn a_target_that_serves_a_changed_block_is_out_for_the_object() {
    for change in [Change::Block(0), Change::Proof(0)] {
        let outcome = fetch(holds().with(change), &[CARRIES, CARRIES]).await;
        assert!(outcome.is_unavailable(), "{:?}", outcome.ended);
        assert!(outcome.kept.blocks().get(&0).is_none(), "a bad block");
        assert!(outcome.asked.iter().sum::<usize>() <= 2, "one try each");
    }
}
