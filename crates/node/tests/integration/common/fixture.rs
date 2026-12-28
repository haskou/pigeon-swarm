// SPDX-License-Identifier: AGPL-3.0-only
//! Data directories that process tests start a node on.
//!
//! A node grinds a real proof of work at the floor when its key has none (ADR
//! 0034 section 2.4: 2^28 hashes, 19 s on average), and no test path lowers
//! the floor. A fixture identity is a sealed node secret and identity key
//! under [`super::OPERATOR_KEY_BYTES`] chosen so that its least floor nonce is
//! below 2^22, with the real proof the product grinder finds for it: a start on
//! a copy verifies the stored proof and listens at once, and a start without
//! the proof grinds in under a second.

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use libp2p::PeerId;
use pigeon_crypto::{
    node_keys::{NodeInstance, OperatorKey, open_identity_seed},
    node_pow::{OWN_DIFFICULTY, PowDifficulty},
};
use pigeon_node::identity::{NodeKeypair, proof::OwnProof};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::locked_memory::LockedBytes;

#[path = "../fixtures/node_identities.rs"]
pub mod node_identities;

use node_identities::{FastIdentity, IdentityData};

const NODE_SECRET_FILE: &str = "node-secret.public.v1";
const IDENTITY_FILE: &str = "identity.public.v1";
const PROOF_FILE: &str = "node-proof.public.v1";

/// A fixture identity.
#[derive(Clone, Copy, Debug)]
pub enum Fixture {
    /// The identity `NodeProcess::spawn` provisions.
    A,
    /// A second identity, for a test that starts two nodes that meet.
    B,
}

impl Fixture {
    fn data(self) -> &'static FastIdentity {
        match self {
            Self::A => &node_identities::A,
            Self::B => &node_identities::B,
        }
    }

    /// The `PeerId` of the identity key.
    pub fn peer_id(self) -> PeerId {
        self.data().keys.peer_id.parse().unwrap()
    }

    /// The proof of the least floor nonce.
    pub fn floor_proof(self) -> [u8; 9] {
        self.data().keys.floor_proof()
    }

    /// A proof with 20 to 27 zero bits: valid at no accepted difficulty.
    pub fn below_floor_proof(self) -> [u8; 9] {
        self.data().below_floor_proof()
    }

    /// A proof with exactly 28 zero bits: valid at the floor and at no more.
    pub fn exact_28_proof(self) -> [u8; 9] {
        self.data().exact_28_proof()
    }
}

/// A node of a test that runs it in the test process: the key holder of a
/// fixture identity and the real floor proof of its key, which a node checks at
/// its own start like the proof file of a data directory.
pub struct NodeIdentity {
    /// The key holder, which `Node::with_identity` builds the swarm from.
    pub keypair: NodeKeypair,
    /// The floor proof of the key, verified for it.
    pub own: OwnProof,
}

impl NodeIdentity {
    /// The `PeerId` of the identity.
    pub fn peer_id(&self) -> PeerId {
        self.keypair.peer_id()
    }
}

/// The identity of `ALL[index]` (`A`, `B`, then the four others).
pub fn node_identity(index: usize) -> NodeIdentity {
    let data = node_identities::ALL[index];
    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block
        .bytes_mut()
        .copy_from_slice(&super::OPERATOR_KEY_BYTES);
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    let seed = open_identity_seed(&charter, &key, &NodeInstance::Public, &data.identity()).unwrap();
    let keypair = NodeKeypair::from_identity_seed(seed).unwrap();
    let own = OwnProof::from_stored(&keypair.public_bytes(), &data.floor_proof(), grind_target())
        .expect("the floor proof of a fixture identity must verify");
    NodeIdentity { keypair, own }
}

/// A node identity that no earlier call of this test process returned: a test
/// that starts several nodes in one process needs one `PeerId` for each. There
/// are six; every test is its own process under nextest.
pub fn next_node_identity() -> NodeIdentity {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let index = NEXT.fetch_add(1, Ordering::Relaxed);
    assert!(
        index < node_identities::ALL.len(),
        "a test process holds at most six fixture node identities"
    );
    node_identity(index)
}

/// The difficulty a node checks its own proof at with the default settings.
fn grind_target() -> PowDifficulty {
    PowDifficulty::FLOOR.max(OWN_DIFFICULTY)
}

/// A private temporary directory holding `data/`, a copy of a fixture identity.
/// Removed when dropped.
pub struct FixtureDir {
    directory: tempfile::TempDir,
}

impl FixtureDir {
    /// A copy of `fixture`: both sealed files and its floor proof.
    pub fn copy(fixture: Fixture) -> Self {
        let directory = pigeon_platform::data_dir::private_tempdir().unwrap();
        let data = directory.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        provision(&data, fixture);
        Self { directory }
    }

    /// The same copy with no proof file.
    #[must_use]
    pub fn without_proof(self) -> Self {
        fs::remove_file(self.data().join(PROOF_FILE)).unwrap();
        self
    }

    /// The same copy with `proof` as its proof file.
    #[must_use]
    pub fn with_proof(self, proof: [u8; 9]) -> Self {
        write_private(&self.data().join(PROOF_FILE), &proof);
        self
    }

    /// The data directory, to join file names to or to give to a node.
    pub fn data(&self) -> PathBuf {
        self.directory.path().join("data")
    }

    /// The sealed files of the directory: name and bytes, by name.
    pub fn sealed_files(&self) -> Vec<(String, Vec<u8>)> {
        [NODE_SECRET_FILE, IDENTITY_FILE]
            .into_iter()
            .map(|name| (name.to_owned(), fs::read(self.data().join(name)).unwrap()))
            .collect()
    }
}

/// Puts `fixture` into the existing directory `data` unless it holds a node key
/// file already, so a restart on the same directory keeps its identity.
pub fn provision_if_fresh(data: &Path, fixture: Fixture) {
    let has_key = [NODE_SECRET_FILE, IDENTITY_FILE]
        .into_iter()
        .any(|name| data.join(name).exists());
    if data.is_dir() && !has_key {
        provision(data, fixture);
    }
}

/// Makes the data directory `data` (mode `0700`) and puts `fixture` into it.
pub fn seed_data_dir(data: &Path, fixture: Fixture) {
    fs::create_dir(data).unwrap();
    fs::set_permissions(data, fs::Permissions::from_mode(0o700)).unwrap();
    provision(data, fixture);
}

fn provision(data: &Path, fixture: Fixture) {
    provision_keys(data, &fixture.data().keys);
}

/// Puts an identity that no [`Fixture`] has into the existing and empty directory `data`, for a
/// test that starts a third node process.
pub fn provision_third(data: &Path) {
    provision_keys(data, &node_identities::EXTRA[0]);
}

fn provision_keys(data: &Path, identity: &IdentityData) {
    write_private(&data.join(NODE_SECRET_FILE), &identity.node_secret());
    write_private(&data.join(IDENTITY_FILE), &identity.identity());
    write_private(&data.join(PROOF_FILE), &identity.floor_proof());
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
