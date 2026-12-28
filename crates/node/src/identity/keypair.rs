// SPDX-License-Identifier: AGPL-3.0-only
//! The node-side holder of the libp2p key (ADR 0031 section 5.5, requirements
//! 2 and 3): the one type in the node that owns an `identity::Keypair`.
//!
//! It has no `Clone`, `Debug`, `Display` or `Serialize`. It offers the public
//! part, a signature, this node as an end of a forwarded path, and one function
//! that hands a single copy to the swarm builder, so while the swarm is built two
//! copies live (the holder's and the builder's) and one afterwards.

use std::time::Duration;

use libp2p::{
    PeerId,
    identity::{DecodingError, Keypair, PublicKey, SigningError},
    tls::certificate::GenError,
};
use pigeon_crypto::{node_keys::NodeIdentitySeed, node_pow::PROOF_LEN};
use pigeon_net::forwarding::InnerEnd;

/// The libp2p key could not be built from the seed.
#[derive(Debug, thiserror::Error)]
pub enum KeypairError {
    /// The seed does not decode to a libp2p key.
    #[error("the identity seed is not an Ed25519 key")]
    Decoding(#[source] DecodingError),
    /// The key built from the seed is of another type than Ed25519.
    #[error("the identity key is not an Ed25519 key")]
    NotEd25519,
}

/// The libp2p key of the node, built once from the opened identity seed.
pub struct NodeKeypair {
    key: Keypair,
    /// The 32 bytes of the public key, which the proof of work is ground for.
    public_bytes: [u8; 32],
}

impl NodeKeypair {
    /// Builds the key from `seed`, which is wiped by the build (the one use of
    /// `Keypair::ed25519_from_bytes`, ADR 0031 section 5.5 requirement 1). A
    /// seed leaves `pigeon_crypto::node_keys` only from the opener of a sealed
    /// identity file, so no caller can build the holder from plain bytes.
    ///
    /// # Errors
    ///
    /// The seed is not an Ed25519 key.
    pub fn from_identity_seed(seed: NodeIdentitySeed) -> Result<Self, KeypairError> {
        let key = seed
            .with_keypair_bytes(|block| Keypair::ed25519_from_bytes(block))
            .map_err(KeypairError::Decoding)?;
        let public_bytes = key
            .public()
            .try_into_ed25519()
            .map_err(|_| KeypairError::NotEd25519)?
            .to_bytes();
        Ok(Self { key, public_bytes })
    }

    /// The 32 bytes of the Ed25519 public key: the key of the `PeerId`.
    #[must_use]
    pub const fn public_bytes(&self) -> [u8; 32] {
        self.public_bytes
    }

    /// The public key; the `PeerId` is made from it.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.key.public()
    }

    /// The `PeerId` of the node.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        PeerId::from(self.key.public())
    }

    /// Signs `message` with the key.
    ///
    /// # Errors
    ///
    /// The signature could not be made.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningError> {
        self.key.sign(message)
    }

    /// This node as an end of the forwarded paths of its network, with its node `proof` on
    /// the public one. A handshake has `within`. It signs a certificate with the key here and
    /// keeps that certificate and its own short-lived key, never a copy of this one.
    ///
    /// # Errors
    ///
    /// No certificate could be made.
    pub(crate) fn path_end(
        &self,
        proof: Option<[u8; PROOF_LEN]>,
        within: Duration,
    ) -> Result<InnerEnd, GenError> {
        InnerEnd::new(&self.key, proof, within)
    }

    /// The one copy of the key for the swarm builder, which takes it by value.
    #[must_use]
    pub(crate) fn for_swarm(&self) -> Keypair {
        self.key.clone()
    }
}

/// A holder of a key that no other call of this process returned, for the
/// tests of the node: a new node secret and identity seed are sealed and opened
/// under a test operator key, the way a start does (never a generated key: the
/// generator is banned).
#[cfg(test)]
pub(crate) fn test_node_keypair() -> NodeKeypair {
    use pigeon_crypto::node_keys::{
        NodeInstance, OperatorKey, open_identity_seed, open_node_secret, seal_new_identity_seed,
        seal_new_node_secret,
    };
    use pigeon_node_charter::NodeCharter;
    use pigeon_platform::{clock::SystemClock, locked_memory::LockedBytes};

    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().fill(0x5a);
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    let instance = NodeInstance::Public;
    let secret_file = seal_new_node_secret(&charter, &key, &instance, &SystemClock).unwrap();
    let secret = open_node_secret(&charter, &key, &instance, secret_file.as_bytes()).unwrap();
    let seed_file =
        seal_new_identity_seed(&charter, &key, &secret, &instance, &SystemClock).unwrap();
    let seed = open_identity_seed(&charter, &key, &instance, seed_file.as_bytes()).unwrap();
    NodeKeypair::from_identity_seed(seed).unwrap()
}

/// A client-style key of a fixed seed that no other call of this process
/// returned, for the tests that need a plain libp2p key.
#[cfg(test)]
pub(crate) fn test_keypair() -> Keypair {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut seed = [0_u8; 32];
    seed[..8].copy_from_slice(&u64::from(std::process::id()).to_be_bytes());
    seed[8..16].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    Keypair::ed25519_from_bytes(seed).unwrap()
}

/// A key and its own proof that a unit test of the node starts from: a node
/// takes only a proof that verifies for its key, and a grind of a random key
/// takes 19 s on average, so the tests use the fixture identity `A`.
#[cfg(test)]
pub(crate) fn test_node_identity() -> (NodeKeypair, crate::identity::proof::OwnProof) {
    use crate::identity::fixture_a;
    use pigeon_crypto::node_keys::{NodeInstance, OperatorKey, open_identity_seed};
    use pigeon_crypto::node_pow::PowDifficulty;
    use pigeon_node_charter::NodeCharter;
    use pigeon_platform::locked_memory::LockedBytes;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().fill(0x5a);
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    let seed = open_identity_seed(
        &charter,
        &key,
        &NodeInstance::Public,
        &unhex(fixture_a::IDENTITY_HEX),
    )
    .unwrap();
    let keypair = NodeKeypair::from_identity_seed(seed).unwrap();
    let stored: [u8; 9] = unhex(fixture_a::FLOOR_PROOF_HEX).try_into().unwrap();
    let own = crate::identity::proof::OwnProof::from_stored(
        &keypair.public_bytes(),
        &stored,
        PowDifficulty::FLOOR,
    )
    .unwrap();
    (keypair, own)
}
