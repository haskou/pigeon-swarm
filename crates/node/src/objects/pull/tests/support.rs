// SPDX-License-Identifier: AGPL-3.0-only
//! The place of a pull, its order and its end.

use std::{
    fs,
    future::Future,
    sync::{
        Arc, Mutex,
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::Duration,
};

use libp2p::{Multiaddr, PeerId, identity::Keypair, multiaddr::Protocol};
use pigeon_platform::{
    data_dir::{self, private_tempdir},
    key_files::NodeInstanceName,
};
use pigeon_proto::{
    block_protocol::ObjectUnavailable,
    object_manifest::{BlockSize, ObjectRoot},
};

use super::{super::Puller, holder::Holder, nodes::Way};
use crate::{
    config::PeerAddr,
    objects::{
        ImportOrder, ObjectStore, PullFailure, PullOrder, PullPeers, PullState, StoreCap,
        test_support::{BLOCK, object_file, object_files, pattern},
    },
};

/// The real time that a test may take. It ends a loop that never gives the thread back, which
/// no timer of the runtime can.
const HANG_GUARD: Duration = Duration::from_secs(10);

/// 1 MiB, the least cap.
pub(super) const CAP: u64 = StoreCap::MIN_BYTES;

/// Runs `work` with a clock that stands still while anything runs. A test that does not end
/// within [`HANG_GUARD`] fails.
pub(super) fn paused<F: Future<Output = ()>>(work: impl FnOnce() -> F + Send + 'static) {
    let (done, ended) = channel();
    let running = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(work());
        let _ = done.send(());
    });
    match ended.recv_timeout(HANG_GUARD) {
        Err(RecvTimeoutError::Timeout) => panic!("the pull does not end"),
        Ok(()) | Err(RecvTimeoutError::Disconnected) => {
            if let Err(panic) = running.join() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

/// `blocks` blocks of 64 KiB, the last one a byte short. The first byte is `name`.
pub(super) fn object(name: u8, blocks: usize) -> Vec<u8> {
    let mut bytes = pattern(blocks * BLOCK - 1);
    bytes[0] = name;
    bytes
}

pub(super) fn holder(object: &[u8]) -> Arc<Holder> {
    Arc::new(Holder::of(object))
}

pub(super) fn public() -> NodeInstanceName {
    NodeInstanceName::public()
}

pub(super) fn peer(name: u8) -> PeerId {
    let key = Keypair::ed25519_from_bytes([name; 32]).unwrap();
    key.public().to_peer_id()
}

/// An order of the public network, which names the nodes 1 and 2.
pub(super) fn order(root: ObjectRoot) -> PullOrder {
    let peers = [1, 2].map(|name| PeerAddr {
        addr: Multiaddr::empty()
            .with(Protocol::Ip4([203, 0, 114, name].into()))
            .with(Protocol::Tcp(4001))
            .with(Protocol::P2p(peer(name))),
        peer_id: peer(name),
    });
    PullOrder {
        network: public(),
        root,
        peers: PullPeers::new(peers.to_vec()).unwrap(),
    }
}

/// A data directory, with a connection of the owner beside the one of the node.
pub(super) struct Place {
    root: tempfile::TempDir,
    pub(super) store: ObjectStore,
}

impl Place {
    pub(super) fn new() -> Self {
        let root = private_tempdir().unwrap();
        data_dir::prepare(&root.path().join("data")).unwrap();
        let store = ObjectStore::open(&root.path().join("data")).unwrap();
        Self { root, store }
    }

    fn data_dir(&self) -> std::path::PathBuf {
        self.root.path().join("data")
    }

    /// The node after a start: a connection to the rows of its own.
    pub(super) fn puller(&self) -> Puller {
        let store = ObjectStore::open(&self.data_dir()).unwrap();
        Puller::new(Arc::new(Mutex::new(store)), StoreCap::new(CAP).unwrap())
    }

    /// Orders the object `root` and pulls it from `ways`.
    pub(super) async fn pull(&self, root: ObjectRoot, ways: &[Way]) -> Option<PullState> {
        self.pull_with(&self.puller(), root, ways).await
    }

    pub(super) async fn pull_with(
        &self,
        puller: &Puller,
        root: ObjectRoot,
        ways: &[Way],
    ) -> Option<PullState> {
        let order = order(root);
        self.store.order_pull(&order).unwrap();
        let ended = puller.run(&order, ways).await.unwrap();
        // The command reads the same end from the row.
        assert_eq!(self.state(&root), ended, "the row says something else");
        ended
    }

    pub(super) fn state(&self, root: &ObjectRoot) -> Option<PullState> {
        self.store.pull_state(&public(), root).unwrap()
    }

    pub(super) fn import(&self, object: &[u8]) -> ObjectRoot {
        let order = ImportOrder {
            network: &public(),
            cap: StoreCap::new(CAP).unwrap(),
            block_size: BlockSize::MIN,
        };
        let held = self
            .store
            .import_from(&order, &mut &object[..], object.len() as u64);
        held.unwrap().root
    }

    pub(super) fn file(&self, root: &ObjectRoot, kind: &str) -> std::path::PathBuf {
        object_file(&self.data_dir(), &public(), root, kind)
    }

    pub(super) fn files(&self) -> usize {
        object_files(&self.data_dir()).len()
    }

    /// The object of `holder` is held as an import of it would be: its bytes, and each proof at
    /// the start of its slot with zeros behind it.
    pub(super) fn assert_held(&self, object: &[u8], holder: &Holder) {
        let root = holder.manifest().object_root();
        let blocks = fs::read(self.file(root, "blocks")).unwrap();
        assert!(blocks == object, "other bytes");
        let count = holder.manifest().manifest().block_count();
        let slot = holder.tree().proof(0).unwrap().len();
        let proofs = (0..count).flat_map(|index| {
            let mut proof = holder.tree().proof(index).unwrap();
            proof.resize(slot, 0);
            proof
        });
        let kept = fs::read(self.file(root, "proofs")).unwrap();
        assert!(kept == proofs.collect::<Vec<u8>>(), "other proofs");
        let held = self.store.list(&public()).unwrap();
        assert!(held.iter().any(|held| held.root == *root), "not held");
    }
}

/// The end of a pull that got the whole of `object`.
pub(super) const fn held(object: &[u8]) -> PullState {
    PullState::Held {
        object_len: object.len() as u64,
    }
}

/// The end of a pull of `object` for which `holders_asked` nodes had a try.
pub(super) const fn unavailable(object: ObjectRoot, holders_asked: usize) -> PullState {
    PullState::Failed(PullFailure::Unavailable(ObjectUnavailable {
        object,
        holders_asked,
    }))
}
