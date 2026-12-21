// SPDX-License-Identifier: AGPL-3.0-only
//! Keys and proofs of the start-step-7 tests, computed outside the crate by an
//! independent model: Python 3 `hashlib` for the digests and the least nonces,
//! and an RFC 8032 Ed25519 model for the public keys. A fast key's seed is
//! `SHA-256(label || i)` with a fixed search label and `i` a big-endian `u32`;
//! it is kept because its least nonce at the floor (28 bits) is small, so a real
//! grind of the product grinder at the floor runs in well under a second.
//!
//! The digest input is `"pigeon.node-peerid-pow.v1" || 0x00 || 0x01 || key ||
//! nonce` (ADR 0034 section 2.1), the nonce big endian.

use libp2p::{PeerId, identity::Keypair};
use pigeon_crypto::node_pow::{PROOF_LEN, PROOF_VERSION};

/// A fast key: its seed, its public key, its least nonce at the floor, and a
/// nonce below the floor.
pub(crate) struct FastKey {
    /// The Ed25519 seed that `libp2p` turns into `public`.
    pub(crate) seed: [u8; 32],
    /// The Ed25519 public key.
    pub(crate) public: [u8; 32],
    /// The least nonce from 0 with at least 28 leading zero bits.
    pub(crate) floor_nonce: u64,
    /// A nonce whose digest has from 20 to 27 leading zero bits.
    pub(crate) below_floor_nonce: u64,
}

impl FastKey {
    /// The key pair of the seed, as a peer of the tests holds it.
    pub(crate) fn keypair(&self) -> Keypair {
        Keypair::ed25519_from_bytes(self.seed).unwrap()
    }

    /// The `PeerId` of the key.
    pub(crate) fn peer_id(&self) -> PeerId {
        self.keypair().public().to_peer_id()
    }

    /// The 9-byte proof of the least floor nonce.
    pub(crate) fn floor_proof(&self) -> [u8; PROOF_LEN] {
        proof(PROOF_VERSION, self.floor_nonce)
    }

    /// The 9-byte proof of the nonce below the floor.
    pub(crate) fn below_floor_proof(&self) -> [u8; PROOF_LEN] {
        proof(PROOF_VERSION, self.below_floor_nonce)
    }
}

/// i = 252 (seed `b2a0357a67085b4fbc57fcb8d683b49923afa8bcaed6137345d3bcb78f8a668c`):
/// least floor nonce 46 665, exactly 28 zero bits; 371 639 has 20.
pub(crate) const FAST_252: FastKey = FastKey {
    seed: hex32("b2a0357a67085b4fbc57fcb8d683b49923afa8bcaed6137345d3bcb78f8a668c"),
    public: hex32("055ddcfef55bfcc5c696d28a64f2c3c39863f847dbd20f4c1c8b9562117732ba"),
    floor_nonce: 46_665,
    below_floor_nonce: 371_639,
};

/// i = 153 (seed `0c42074d9e9b595fd26cdadc2c5b038e64a2854a7bf5a832bc6e89fc174aa6dc`):
/// least floor nonce 302 386, exactly 28 zero bits.
pub(crate) const FAST_153: FastKey = FastKey {
    seed: hex32("0c42074d9e9b595fd26cdadc2c5b038e64a2854a7bf5a832bc6e89fc174aa6dc"),
    public: hex32("a1e3d7cab53d81c8310c7a6bd987e576908644002f587e133e7f4f884c2b6454"),
    floor_nonce: 302_386,
    below_floor_nonce: 605_087,
};

/// i = 77 (seed `562d59c42c0a7d7b79500532dbf4704de99384914f6865c0e2fc16b4d04989e4`):
/// least floor nonce 1 393 393, exactly 28 zero bits.
pub(crate) const FAST_77: FastKey = FastKey {
    seed: hex32("562d59c42c0a7d7b79500532dbf4704de99384914f6865c0e2fc16b4d04989e4"),
    public: hex32("fda3e75da84935e3abf54a8f14d3b43955e628bcd97ccb0859863455bdf6c1d1"),
    floor_nonce: 1_393_393,
    below_floor_nonce: 1_426_663,
};

/// i = 34 (seed `db42057040ae82ad70f1d34b046d279442d7769e72dac96ab69f923fc635eb91`):
/// least floor nonce 1 817 963, which has 29 zero bits, so it is also the least
/// nonce at 29 bits.
pub(crate) const FAST_34: FastKey = FastKey {
    seed: hex32("db42057040ae82ad70f1d34b046d279442d7769e72dac96ab69f923fc635eb91"),
    public: hex32("b3e873f8517dc80d8334a5630d7b1bb95870f3f23b6bfb4d185312a4c5402b4f"),
    floor_nonce: 1_817_963,
    below_floor_nonce: 1_359_537,
};

/// A nonce of key i = 34 whose digest has exactly 28 zero bits: valid at the
/// floor, below 29. Digest
/// `0000000efa4caaa654080a27d8bd24f6ffa589e955b4707911a172c157449fea`.
pub(crate) const FAST_34_EXACT_28_NONCE: u64 = 4_980_534_362;

/// The identity point (order 1), canonical encoding: not a node key.
pub(crate) const IDENTITY_POINT: [u8; 32] =
    hex32("0100000000000000000000000000000000000000000000000000000000000000");

/// The order-8 point (a small-order key that is not the identity).
pub(crate) const ORDER_8_POINT: [u8; 32] =
    hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");

/// The 38 bytes of the `PeerId` of an Ed25519 key: `00 24 08 01 12 20 || key`.
pub(crate) fn ed25519_peer_id_bytes(key: &[u8; 32]) -> Vec<u8> {
    let mut bytes = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    bytes.extend_from_slice(key);
    bytes
}

/// The 9 bytes `version || nonce` (big endian).
pub(crate) fn proof(version: u8, nonce: u64) -> [u8; PROOF_LEN] {
    let mut bytes = [0_u8; PROOF_LEN];
    bytes[0] = version;
    bytes[1..].copy_from_slice(&nonce.to_be_bytes());
    bytes
}

/// 32 bytes from 64 lowercase hex digits.
pub(crate) const fn hex32(text: &str) -> [u8; 32] {
    let bytes = text.as_bytes();
    let mut out = [0_u8; 32];
    let mut at = 0;
    while at < 32 {
        out[at] = (nibble(bytes[2 * at]) << 4) | nibble(bytes[2 * at + 1]);
        at += 1;
    }
    out
}

const fn nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("lowercase hex only"),
    }
}
