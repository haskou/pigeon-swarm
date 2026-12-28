// SPDX-License-Identifier: AGPL-3.0-only
//! One download and its replicas. Each replica is the receiver of a network of
//! its own from the bulk stream tests, and the download opens the streams of the
//! senders. A paused clock moves only when a test says so.

use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncWrite},
    identity::Keypair,
};
use tokio::{sync::oneshot, task::JoinHandle, time::Instant};

use super::{
    DownloadError, DownloadLimits, DownloadSettings, MILLISECOND, Object, Shelf, download,
    stock::{DiskFull, Stock, Store},
};
use crate::{
    blocks::{BlockSource, BlockStream, serve},
    bulk::{
        BulkStream, OpenFailure,
        tests::network::{Network, Setup},
    },
};

/// The bulk streams of a connection, as a node has them.
const PLACES: usize = 4;

const SECOND: Duration = Duration::from_secs(1);

/// What a download gives back.
pub(super) type Outcome = Result<(), DownloadError<DiskFull>>;

/// Counts what happens on the streams of every network, so that the field knows
/// when nothing is left to do.
#[derive(Clone, Default)]
struct Moves(Arc<AtomicUsize>);

impl Moves {
    fn count(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn so_far(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// A bulk stream whose bytes are counted.
pub(super) struct Counted {
    stream: BulkStream,
    read: Arc<AtomicUsize>,
    moves: Moves,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.moves.count();
    }
}

impl BlockStream for Counted {
    fn progress(&self) {
        self.stream.progress();
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let read = ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        self.moves.count();
        self.read.fetch_add(read, Ordering::AcqRel);
        Poll::Ready(Ok(read))
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.moves.count();
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_close(cx)
    }
}

/// A stream that the download wants, and where it goes.
struct Wish {
    network: usize,
    sender: usize,
    answer: oneshot::Sender<Result<BulkStream, OpenFailure>>,
}

/// What the sources share with the field.
#[derive(Clone, Default)]
struct Shared {
    wishes: Arc<Mutex<VecDeque<Wish>>>,
    /// The bytes that each stream of the download read.
    read: Arc<Mutex<Vec<Arc<AtomicUsize>>>>,
    moves: Moves,
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One connection to a replica.
#[derive(Clone)]
struct Connection {
    network: usize,
    sender: usize,
    peer: PeerId,
    shared: Shared,
}

impl BlockSource for Connection {
    type Stream = Counted;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        PLACES
    }

    fn open(&self) -> impl Future<Output = Result<Counted, OpenFailure>> + Send {
        let (answer, opened) = oneshot::channel();
        lock(&self.shared.wishes).push_back(Wish {
            network: self.network,
            sender: self.sender,
            answer,
        });
        self.shared.moves.count();
        async move {
            let stream = opened.await.unwrap_or(Err(OpenFailure::Failed))?;
            let read = Arc::<AtomicUsize>::default();
            lock(&self.shared.read).push(Arc::clone(&read));
            let moves = self.shared.moves.clone();
            Ok(Counted {
                stream,
                read,
                moves,
            })
        }
    }
}

/// One replica at the other end.
struct Replica {
    network: Network,
    /// `None` for one that takes every stream and never says a word.
    stock: Option<Arc<Stock>>,
    unanswered: Vec<BulkStream>,
}

/// The replicas and the connections to them.
pub(super) struct Field {
    replicas: Vec<Replica>,
    connections: Vec<Connection>,
    shared: Shared,
}

impl Field {
    /// Replicas with one connection each, the silent ones without a stock.
    pub(super) async fn new<const N: usize>(stocks: [Option<Stock>; N]) -> Self {
        let mut field = Self {
            replicas: Vec::new(),
            connections: Vec::new(),
            shared: Shared::default(),
        };
        for stock in stocks {
            field.add(stock, 1).await;
        }
        field
    }

    /// One replica with `count` connections.
    pub(super) async fn with_connections(stock: Stock, count: usize) -> Self {
        let mut field = Self::new([]).await;
        field.add(Some(stock), count).await;
        field
    }

    async fn add(&mut self, stock: Option<Stock>, count: usize) {
        let senders = vec![Setup::sender(PLACES); count];
        let receiver = Setup::new(PLACES, 512, PLACES);
        let network = self.replicas.len();
        let seed = u8::try_from(network).expect("a few replicas") + 100;
        let key = Keypair::ed25519_from_bytes([seed; 32]).expect("a key");
        let peer = key.public().to_peer_id();
        for sender in 0..count {
            self.connections.push(Connection {
                network,
                sender,
                peer,
                shared: self.shared.clone(),
            });
        }
        self.replicas.push(Replica {
            network: Network::connect(&receiver, &senders).await,
            stock: stock.map(Arc::new),
            unanswered: Vec::new(),
        });
    }

    /// The network of a replica.
    pub(super) fn network(&mut self, replica: usize) -> &mut Network {
        &mut self.replicas[replica].network
    }

    /// The stock of a replica that has one.
    pub(super) fn stock(&self, replica: usize) -> &Stock {
        let stock = self.replicas[replica].stock.as_ref();
        stock.expect("a replica that serves")
    }

    /// The streams that each replica counts now.
    pub(super) fn held(&self) -> Vec<usize> {
        let replicas = self.replicas.iter();
        replicas
            .map(|replica| replica.network.held_in_all())
            .collect()
    }

    /// The bytes that each stream of the download read, in the order in which
    /// the streams opened.
    pub(super) fn read(&self) -> Vec<usize> {
        let read = lock(&self.shared.read);
        read.iter()
            .map(|read| read.load(Ordering::Acquire))
            .collect()
    }

    /// Starts a download of `wanted` as a task, and runs it until it ends or
    /// waits for the clock.
    pub(super) async fn start(
        &mut self,
        object: &Object,
        wanted: Vec<std::ops::Range<u64>>,
        store: &Store,
        settings: DownloadSettings,
    ) -> JoinHandle<Outcome> {
        let limits = DownloadLimits::new(settings).expect("limits in their ranges");
        let (object, mut store) = (object.clone(), store.clone());
        let sources = self.connections.clone();
        let task = tokio::spawn(async move {
            let root = object.root();
            download(root, &object, &wanted, &sources, &mut store, &limits).await
        });
        self.settle().await;
        task
    }

    /// Runs everything until nothing is left to do at this time.
    pub(super) async fn settle(&mut self) {
        loop {
            let before = self.shared.moves.so_far();
            for replica in &mut self.replicas {
                replica.network.settle().await;
                replica.accept(&self.shared.moves);
                replica.network.settle().await;
            }
            self.open_streams().await;
            // Without a replica no network gives the download its turn.
            tokio::task::yield_now().await;
            if self.shared.moves.so_far() == before {
                return;
            }
        }
    }

    /// Opens what the download wished for.
    async fn open_streams(&mut self) {
        loop {
            let wish = lock(&self.shared.wishes).pop_front();
            let Some(wish) = wish else { return };
            let network = &mut self.replicas[wish.network].network;
            network.open(wish.sender, 1).await;
            let failure = network.take_failures(wish.sender).pop();
            let opened = network.take_opened(wish.sender).pop();
            // Neither of the two is a connection that ended.
            let opened = opened.ok_or(failure.unwrap_or(OpenFailure::Failed));
            drop(wish.answer.send(opened));
            self.shared.moves.count();
        }
    }

    /// Moves the clock second by second to `time` after `start`, and checks that
    /// the download ends exactly then.
    pub(super) async fn ends_at(
        &mut self,
        download: JoinHandle<Outcome>,
        start: Instant,
        time: Duration,
    ) -> Outcome {
        while start.elapsed() + SECOND < time {
            self.advance(SECOND).await;
        }
        if !time.is_zero() {
            let left = time.saturating_sub(start.elapsed() + MILLISECOND);
            self.advance(left).await;
            assert!(!download.is_finished(), "an end before {time:?}");
            self.advance(MILLISECOND).await;
        }
        assert!(download.is_finished(), "no end at {time:?}");
        download.await.expect("a download without a panic")
    }

    async fn advance(&mut self, time: Duration) {
        tokio::time::advance(time).await;
        self.settle().await;
    }
}

impl Replica {
    /// Serves the streams that came, or keeps them without a word.
    fn accept(&mut self, moves: &Moves) {
        for stream in self.network.take_accepted() {
            moves.count();
            let Some(stock) = &self.stock else {
                self.unanswered.push(stream);
                continue;
            };
            let stream = Counted {
                stream,
                read: Arc::default(),
                moves: moves.clone(),
            };
            let stock = Arc::clone(stock);
            // How it ends is what the block protocol tests check.
            tokio::spawn(async move { serve(stream, &*stock).await });
        }
    }
}

/// A stock of `object` alone.
pub(super) fn stock(object: &Object) -> Stock {
    Stock::of(Shelf::of(&[object]))
}
