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
};

use libp2p::PeerId;

#[path = "../fixtures/node_identities.rs"]
pub mod node_identities;

use node_identities::FastIdentity;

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
    let identity = &fixture.data().keys;
    write_private(&data.join(NODE_SECRET_FILE), &identity.node_secret());
    write_private(&data.join(IDENTITY_FILE), &identity.identity());
    write_private(&data.join(PROOF_FILE), &fixture.floor_proof());
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
