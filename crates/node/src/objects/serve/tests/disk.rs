// SPDX-License-Identifier: AGPL-3.0-only
//! How many reads run at once, and a disk that fails.

use std::{
    io,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use libp2p::{PeerId, futures::future::join_all};
use pigeon_proto::object_manifest::{BlockSize, TreeRoot};

use super::{
    super::*,
    stored::Stored,
    support::{BLOCK, LARGE, NODE, direct, limits, root, server, stranger},
};

/// The reads that a node runs at once.
const PLACES: usize = 16;
/// Reads that are asked for together, 8 for each of 8 peers.
const TOGETHER: u8 = 64;

/// The manifest of an object of two blocks.
fn two_blocks() -> ObjectManifest {
    let len = (2 * BLOCK).try_into().unwrap();
    ObjectManifest::new(BlockSize::MIN, len, TreeRoot::new([7; 32]))
}

/// Objects whose disk is slow: the first reads stay until one more than the places is there.
#[derive(Default)]
struct Crowd {
    inside: Mutex<Inside>,
    changed: Condvar,
}

#[derive(Default)]
struct Inside {
    now: usize,
    came: usize,
    most: usize,
}

impl Crowd {
    fn visit(&self) {
        let mut inside = self.inside.lock().unwrap_or_else(PoisonError::into_inner);
        inside.now += 1;
        inside.came += 1;
        inside.most = inside.most.max(inside.now);
        self.changed.notify_all();
        if inside.came <= PLACES {
            // Real time, and only the time that a read over the limit gets to show up.
            let one_too_many =
                self.changed
                    .wait_timeout_while(inside, Duration::from_millis(500), |inside| {
                        inside.most <= PLACES
                    });
            inside = one_too_many.unwrap_or_else(PoisonError::into_inner).0;
        }
        inside.now -= 1;
    }

    /// The most calls that were on the disk together since the last time.
    fn most(&self) -> usize {
        let mut inside = self.inside.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *inside).most
    }
}

impl HeldObjects for Crowd {
    fn manifest(&self, _root: &ObjectRoot) -> Result<Option<ObjectManifest>, ObjectStoreError> {
        self.visit();
        Ok(Some(two_blocks()))
    }

    fn read(
        &self,
        _root: &ObjectRoot,
        _manifest: &ObjectManifest,
        _part: ObjectPart,
        _at: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        self.visit();
        Ok(buffer.len())
    }
}

/// Two networks of one node have the same places.
#[tokio::test(start_paused = true)]
async fn at_most_16_files_are_open_at_once_and_none_between_two_reads() {
    let crowd = Arc::new(Crowd::default());
    let places = ReadPlaces::new(PLACES);
    let networks = [(); 2].map(|()| {
        let listed = ListedPeers::Private([].into());
        ObjectServer::new(crowd.clone(), limits(), listed, places.clone())
    });
    let peers = [(); 8].map(|()| PeerId::random());
    let ask = |stream: u8| {
        let requester = direct(peers[usize::from(stream / 8)], stream);
        let provider = networks[usize::from(stream % 2)].provider(requester, None);
        async move { provider.admit(&BlockRequest::Manifest(root(LARGE))).await }
    };

    let answers = join_all((0..TOGETHER).map(ask)).await;
    assert!(answers.iter().all(Result::is_ok), "{TOGETHER} answers");
    assert_eq!(crowd.most(), PLACES, "lookups at once");

    let read = |answer: Result<ObjectAnswer, Refusal>| async {
        let mut buffer = vec![0; 3 * COPY_BYTES];
        answer.ok()?.read(0, 0, &mut buffer).await.ok()
    };
    let reads = join_all(answers.into_iter().map(read)).await;
    assert_eq!(crowd.most(), PLACES, "reads at once");
    let at_most_64_kib = |read: &Option<usize>| *read == Some(COPY_BYTES);
    assert!(reads.iter().all(at_most_64_kib), "{reads:?}");

    let stored = Stored::new();
    let held = stored.public_object(1);
    let mut answer = stored.answer(&held).await.unwrap();
    let mut buffer = vec![0; COPY_BYTES];
    for index in 0..3 {
        assert!(answer.proof(index).await.is_ok());
        assert_eq!(stored.open_files(), [""; 0], "after the proof of {index}");
        assert!(answer.read(index, 0, &mut buffer).await.is_ok());
        assert_eq!(stored.open_files(), [""; 0], "after the block {index}");
    }
}

/// Objects on a disk that fails while `broken` is set.
#[derive(Default)]
struct Failing {
    broken: AtomicBool,
}

impl HeldObjects for Failing {
    fn manifest(&self, _root: &ObjectRoot) -> Result<Option<ObjectManifest>, ObjectStoreError> {
        if self.broken.load(Ordering::Acquire) {
            let full = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL);
            return Err(rusqlite::Error::SqliteFailure(full, None).into());
        }
        Ok(Some(two_blocks()))
    }

    fn read(
        &self,
        _root: &ObjectRoot,
        _manifest: &ObjectManifest,
        _part: ObjectPart,
        _at: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        if self.broken.load(Ordering::Acquire) {
            return Err(io::ErrorKind::StorageFull.into());
        }
        Ok(buffer.len())
    }
}

/// More failures than there are places of any kind: none of them keeps one.
#[tokio::test(start_paused = true)]
async fn a_full_disk_and_a_read_error_leave_the_node_serving() {
    let disk = Arc::new(Failing::default());
    let server = server(disk.clone(), &[]);
    let provider = server.provider(stranger(1), NODE);
    let request = BlockRequest::Manifest(root(LARGE));
    let mut buffer = vec![0; COPY_BYTES];
    let mut answer = provider.admit(&request).await.unwrap();

    disk.broken.store(true, Ordering::Release);
    for _ in 0..100 {
        let refused = provider.admit(&request).await.err();
        assert_eq!(refused, Some(Refusal::Unavailable), "a full disk");
        assert_eq!(answer.proof(1).await, Err(Refusal::Unavailable));
        assert!(answer.read(1, 0, &mut buffer).await.is_err());
    }

    disk.broken.store(false, Ordering::Release);
    drop(answer);
    let mut answer = provider.admit(&request).await.unwrap();
    assert!(answer.proof(1).await.is_ok());
    let read = answer.read(1, 0, &mut buffer).await;
    assert_eq!(read.ok(), Some(COPY_BYTES));
}
