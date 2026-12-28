// SPDX-License-Identifier: AGPL-3.0-only
//! A pull whose row or whose files cannot be changed, and one that needs no node.

use std::{
    fs,
    future::{pending, ready},
    io,
    os::{fd::OwnedFd, unix::fs::symlink},
    path::PathBuf,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncWrite},
};
use pigeon_net::{blocks::BlockStream, bulk::OpenFailure};
use pigeon_platform::{data_dir::private_tempdir, key_files::NodeInstanceName};
use pigeon_proto::object_manifest::{BlockSize, ObjectRoot};
use rusqlite::Connection;
use tokio::time::{Instant, timeout};

use super::*;
use crate::{
    config::parse_peer_addr,
    logging::{subscriber, test_support::Capture},
    objects::{
        ImportOrder, OBJECTS_DB_FILE, PullPeers,
        serve::ObjectPart,
        sources::DirectSource,
        stored_bytes,
        test_support::{BLOCK, object_file, object_files, pattern},
    },
};

const PEER: &str =
    "/ip4/203.0.114.7/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
const NOBODY: [DirectSource; 0] = [];
/// Under the clock of the test, so nobody waits for it.
const BOUND: Duration = Duration::from_secs(60);

/// A node that says these bytes to each request.
struct Teller(Vec<u8>);

impl Teller {
    /// It says the manifest: the code, the length and the bytes (ADR 0009 section 2.9).
    fn of_manifest(manifest: &[u8]) -> Self {
        let length = u8::try_from(manifest.len()).unwrap();
        Self([&[0, length], manifest].concat())
    }
}

/// The bytes that such a node sends.
struct Told(Vec<u8>);

impl BlockSource for Teller {
    type Stream = Told;

    fn peer(&self) -> PeerId {
        PEER.rsplit('/').next().unwrap().parse().unwrap()
    }

    fn streams(&self) -> usize {
        1
    }

    fn open(&self) -> impl Future<Output = Result<Told, OpenFailure>> {
        ready(Ok(Told(self.0.clone())))
    }
}

impl BlockStream for Told {
    fn progress(&self) {}
}

impl AsyncRead for Told {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        into: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let length = into.len().min(self.0.len());
        into[..length].copy_from_slice(&self.0[..length]);
        self.0.drain(..length);
        Poll::Ready(Ok(length))
    }
}

impl AsyncWrite for Told {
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

struct Place {
    root: tempfile::TempDir,
    store: ObjectStore,
}

impl Place {
    fn new() -> Self {
        let root = private_tempdir().unwrap();
        let store = ObjectStore::open(root.path()).unwrap();
        Self { root, store }
    }

    fn puller(&self, cap: u64) -> Puller {
        let store = ObjectStore::open(self.root.path()).unwrap();
        Puller::new(Arc::new(Mutex::new(store)), StoreCap::new(cap).unwrap())
    }

    fn raw(&self) -> Connection {
        Connection::open(self.root.path().join(OBJECTS_DB_FILE)).unwrap()
    }

    fn state(&self, order: &PullOrder) -> Option<PullState> {
        self.store.pull_state(&order.network, &order.root).unwrap()
    }

    /// An order for an object of `blocks` blocks that is whole on the disk already.
    fn ordered_and_whole(&self, blocks: usize) -> (PullOrder, u64) {
        let object = pattern(blocks * BLOCK);
        let import = ImportOrder {
            network: &NodeInstanceName::public(),
            cap: StoreCap::new(StoreCap::MAX_BYTES).unwrap(),
            block_size: BlockSize::MIN,
        };
        let len = object.len() as u64;
        let held = self.store.import_from(&import, &mut &object[..], len);
        let change = "UPDATE objects SET state = 'ordered', peers = ?1";
        assert_eq!(self.raw().execute(change, [PEER]).unwrap(), 1);
        (order(held.unwrap().root), len)
    }

    fn file(&self, order: &PullOrder, kind: &str) -> PathBuf {
        object_file(self.root.path(), &order.network, &order.root, kind)
    }
}

fn order(root: ObjectRoot) -> PullOrder {
    PullOrder {
        network: NodeInstanceName::public(),
        root,
        peers: PullPeers::new(vec![parse_peer_addr(PEER).unwrap()]).unwrap(),
    }
}

/// The trigger stands for a full disk, on which the database cannot change a row.
#[tokio::test(start_paused = true)]
async fn an_end_that_cannot_be_written_is_written_when_the_disk_has_room_again() {
    let place = Place::new();
    let wanted = order(ObjectRoot::new([0x5a; 32]));
    place.store.order_pull(&wanted).unwrap();
    let raw = place.raw();
    raw.execute_batch(
        "CREATE TRIGGER full BEFORE UPDATE ON objects
         BEGIN SELECT RAISE(ABORT, 'disk full'); END",
    )
    .unwrap();
    let capture = Capture::default();
    // The test runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), None));
    let puller = place.puller(StoreCap::MIN_BYTES);
    let mut running = pin!(puller.run(&wanted, &NOBODY));

    let early = timeout(Duration::from_secs(5), &mut running).await;
    assert!(early.is_err(), "it ended: {early:?}");
    assert_eq!(place.state(&wanted), Some(PullState::Ordered));
    raw.execute_batch("DROP TRIGGER full").unwrap();
    let ended = timeout(Duration::from_secs(1), running).await;

    drop(guard);
    let ended = ended.expect("the node does not look again").unwrap();
    assert!(matches!(ended, Some(PullState::Failed(_))), "{ended:?}");
    assert_eq!(place.state(&wanted), ended);
    let log = capture.text();
    let lines = log.lines().filter(|line| line.contains("tries again"));
    assert_eq!(lines.count(), 1, "{log}");
    assert!(!log.contains("5a5a"), "{log}");
}

/// The owner removes the order while the row cannot be written, and while the nodes are dialed.
#[tokio::test(start_paused = true)]
async fn a_removal_ends_a_pull_that_waits_for_its_nodes() {
    let place = Place::new();
    let wanted = order(ObjectRoot::new([0x5a; 32]));
    place.store.order_pull(&wanted).unwrap();
    let puller = place.puller(StoreCap::MIN_BYTES);
    let mut running = pin!(puller.run_with(&wanted, pending::<[DirectSource; 0]>));
    assert!(timeout(BOUND, &mut running).await.is_err());

    assert!(place.store.remove(&wanted.network, &wanted.root).unwrap());

    let start = Instant::now();
    let ended = timeout(BOUND, running).await.expect("it goes on");
    assert_eq!(ended.unwrap(), None);
    assert!(start.elapsed() <= Duration::from_secs(1));
}

/// The nodes would be dialed for nothing.
#[tokio::test(start_paused = true)]
async fn an_object_whose_blocks_are_all_there_needs_no_node() {
    for blocks in [1, 5] {
        let place = Place::new();
        let (wanted, object_len) = place.ordered_and_whole(blocks);
        let puller = place.puller(StoreCap::MIN_BYTES);
        let reach = pending::<[DirectSource; 0]>;

        let ended = timeout(BOUND, puller.run_with(&wanted, reach)).await;

        let held = Some(PullState::Held { object_len });
        assert_eq!(ended.expect("it waits for a node").unwrap(), held);
        assert_eq!(place.state(&wanted), held);
    }
}

/// The first way gives no block, as one whose connection closed after the manifest. The answer
/// with the one block of the object is the code and the block.
#[tokio::test(start_paused = true)]
async fn the_blocks_come_over_ways_that_are_looked_up_after_the_manifest() {
    let place = Place::new();
    let (wanted, object_len) = place.ordered_and_whole(1);
    let manifest = place.store.rows.claim(&wanted).unwrap().unwrap().manifest;
    assert!(place.store.remove(&wanted.network, &wanted.root).unwrap());
    place.store.order_pull(&wanted).unwrap();
    let mut ways = [
        Teller::of_manifest(&manifest.unwrap()),
        Teller([&[0], &pattern(BLOCK)[..]].concat()),
    ]
    .into_iter();
    let puller = place.puller(StoreCap::MIN_BYTES);
    let reach = || ready([ways.next().expect("a third look for ways")]);

    let ended = timeout(BOUND, puller.run_with(&wanted, reach)).await;

    let held = Some(PullState::Held { object_len });
    assert_eq!(ended.expect("it does not end").unwrap(), held);
    assert_eq!(place.state(&wanted), held);
}

#[tokio::test(start_paused = true)]
async fn a_smaller_cap_frees_what_a_pull_kept_and_a_file_that_stays_keeps_its_bytes() {
    // The owner made the cap smaller since the last run.
    let blocks = 20;
    for is_stuck in [false, true] {
        let place = Place::new();
        let (wanted, object_len) = place.ordered_and_whole(blocks);
        let needed = stored_bytes(object_len, BlockSize::MIN).unwrap();
        if is_stuck {
            let path = place.file(&wanted, "blocks");
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
        }
        let puller = place.puller(StoreCap::MIN_BYTES);

        let ended = timeout(BOUND, puller.run(&wanted, &NOBODY)).await;

        let failure = PullFailure::OverCap {
            needed,
            free: StoreCap::MIN_BYTES,
        };
        let failed = Some(PullState::Failed(failure));
        assert_eq!(ended.expect("it does not end").unwrap(), failed);
        assert_eq!(place.state(&wanted), failed);
        let used = if is_stuck { needed } else { 0 };
        assert_eq!(place.store.used_bytes().unwrap(), used, "{is_stuck}");
        if !is_stuck {
            assert_eq!(object_files(place.root.path()), Vec::<PathBuf>::new());
        }
    }
}

/// What an earlier run fetched stays. A new pull leaves no file whose bytes nobody counts.
#[tokio::test(start_paused = true)]
async fn a_file_that_cannot_be_opened_fails_the_pull_as_the_disk() {
    for is_new in [false, true] {
        let place = Place::new();
        let (wanted, object_len) = place.ordered_and_whole(5);
        let rows = &place.store.rows;
        let manifest = rows.claim(&wanted).unwrap().unwrap().manifest.unwrap();
        let blocks = place.file(&wanted, "blocks");
        if is_new {
            fs::remove_file(&blocks).unwrap();
            let change = "UPDATE objects SET manifest = NULL, stored_bytes = 0";
            assert_eq!(place.raw().execute(change, []).unwrap(), 1);
        }
        let proofs = place.file(&wanted, "proofs");
        fs::remove_file(&proofs).unwrap();
        symlink(place.root.path().join("elsewhere"), &proofs).unwrap();
        let puller = place.puller(StoreCap::MIN_BYTES);

        let ended = timeout(
            BOUND,
            puller.run(&wanted, &[Teller::of_manifest(&manifest)]),
        )
        .await;

        let failed = Some(PullState::Failed(PullFailure::Disk));
        assert_eq!(ended.expect("it does not end").unwrap(), failed);
        assert_eq!(place.state(&wanted), failed);
        assert_eq!(blocks.exists(), !is_new);
        let kept = stored_bytes(object_len, BlockSize::MIN).unwrap();
        let used = place.store.used_bytes().unwrap();
        assert_eq!(used, if is_new { 0 } else { kept }, "{is_new}");
    }
}

/// A database that refuses one change. The pull has to wait for it, and never ends instead as
/// if a file had failed.
#[tokio::test(start_paused = true)]
async fn a_change_that_the_database_refuses_is_tried_again_and_is_no_failure_of_the_disk() {
    let needed = |object_len| stored_bytes(object_len, BlockSize::MIN).unwrap();
    // The object fits, or it does not and its files go.
    for (refused, blocks, fits) in [
        ("NEW.state = 'pulling'", 5, true),
        ("NEW.manifest IS NULL", 20, false),
    ] {
        let place = Place::new();
        let (wanted, object_len) = place.ordered_and_whole(blocks);
        let raw = place.raw();
        raw.execute_batch(&format!(
            "CREATE TRIGGER full BEFORE UPDATE ON objects WHEN {refused}
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        ))
        .unwrap();
        let puller = place.puller(StoreCap::MIN_BYTES);
        let mut running = pin!(puller.run(&wanted, &NOBODY));

        let early = timeout(Duration::from_secs(5), &mut running).await;
        assert!(early.is_err(), "{refused}: {early:?}");
        assert_eq!(place.store.used_bytes().unwrap(), needed(object_len));
        raw.execute_batch("DROP TRIGGER full").unwrap();
        let ended = timeout(BOUND, running).await.expect("it does not end");

        let (state, used) = if fits {
            (PullState::Held { object_len }, needed(object_len))
        } else {
            let failure = PullFailure::OverCap {
                needed: needed(object_len),
                free: StoreCap::MIN_BYTES,
            };
            (PullState::Failed(failure), 0)
        };
        assert_eq!(ended.unwrap(), Some(state));
        assert_eq!(place.state(&wanted), Some(state));
        assert_eq!(place.store.used_bytes().unwrap(), used);
    }
}

/// The kernel refuses to sync a pipe.
#[test]
fn a_sync_that_fails_is_told() {
    let (_reader, writer) = io::pipe().unwrap();
    let pipe = fs::File::from(OwnedFd::from(writer));
    assert!(NodeDisk.sync(ObjectPart::Blocks, &pipe).is_err());
    let file = tempfile::tempfile().unwrap();
    NodeDisk.sync(ObjectPart::Blocks, &file).unwrap();
}
