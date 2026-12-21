// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of work in the `PeerId` of a node of the public network (ADR 0034
//! sections 2.1, 2.2, 2.4 and 2.7).
//!
//! The puzzle is `SHA-256("pigeon.node-peerid-pow.v1" || 0x00 || version || key
//! || nonce)` with `d` leading zero bits; the proof is `version || nonce`, 9
//! bytes for version `0x01`. [`verify_node_proof`] checks in the order of
//! section 2.4: the exact length and the version, then the key (a point of the
//! curve, in its one canonical encoding, not of small order), then one hash.
//! [`solve_node_proof`] refuses a bad key before any hash, then counts the
//! nonce up from 0, so the proof of a key is a known value.
//!
//! The public API takes a [`PowDifficulty`], which holds neither a value below
//! the floor nor one above the ceiling (section 2.7); the inner check that
//! takes any number of bits is private and only the unit tests of this module
//! call it with fewer than the floor.

use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest as _, Sha256, block_api::compress256};
use std::ops::RangeInclusive;

/// The length of a version `0x01` proof (ADR 0034 section 2.1).
pub const PROOF_LEN: usize = 9;

/// The only known version: SHA-256 over an Ed25519 `PeerId` key.
pub const PROOF_VERSION: u8 = 0x01;

/// The hash label (ADR 0034 section 2.3), registered in ADR 0001 section 2.3.1.
const LABEL: &[u8; 25] = b"pigeon.node-peerid-pow.v1";

/// The byte between the label and the version (ADR 0034 section 2.1).
const SEPARATOR: u8 = 0x00;

/// The bytes of the hash input before the nonce: label, separator, version, key.
const HEADER_LEN: usize = LABEL.len() + 1 + 1 + KEY_LEN;

/// The length of an Ed25519 public key.
const KEY_LEN: usize = 32;

/// The length of the nonce, big endian.
const NONCE_LEN: usize = 8;

/// The bytes of the hash input (ADR 0034 section 2.2: two SHA-256 blocks).
const INPUT_LEN: usize = HEADER_LEN + NONCE_LEN;

/// The low nonce bytes that change in the second block: the first block holds
/// the header and the other five (ADR 0034 section 2.2).
const SECOND_BLOCK_NONCE_LEN: usize = 3;

/// The bits of the nonce that change between two compressions of the first block.
const SECOND_BLOCK_NONCE_BITS: u32 = 24;

/// The bytes of a SHA-256 block.
const BLOCK_LEN: usize = 64;

/// The length of the hash input in bits, which closes the padding (FIPS 180-4
/// section 5.1.1).
const INPUT_BITS: u64 = 536;

/// The initial hash value of SHA-256 (FIPS 180-4 section 5.3.3).
const SHA256_INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const _: () = assert!(
    INPUT_LEN == 67
        && INPUT_BITS == 8 * INPUT_LEN as u64
        && SECOND_BLOCK_NONCE_BITS as usize == 8 * SECOND_BLOCK_NONCE_LEN
        && HEADER_LEN + NONCE_LEN - SECOND_BLOCK_NONCE_LEN == BLOCK_LEN
        && SECOND_BLOCK_NONCE_LEN + 1 + 8 <= BLOCK_LEN
);

/// The protocol floor in bits (ADR 0034 sections 2.7 and 5, value V1).
const FLOOR_BITS: u8 = 28;

/// The ceiling of the accepted range in bits (ADR 0034 sections 2.7 and 5, V2).
const CEILING_BITS: u8 = 40;

/// A difficulty in bits, from the floor to the ceiling of ADR 0034 section 2.7.
/// No constructor takes a value outside that range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PowDifficulty(u8);

/// A difficulty outside the floor and the ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a proof-of-work difficulty is {floor} to {ceiling} bits, not {bits}")]
pub struct DifficultyOutOfRange {
    /// The refused value.
    pub bits: u8,
    /// The protocol floor.
    pub floor: u8,
    /// The ceiling.
    pub ceiling: u8,
}

impl PowDifficulty {
    /// The protocol floor: 28 bits (ADR 0034 section 5, V1).
    pub const FLOOR: Self = Self(FLOOR_BITS);
    /// The ceiling of the accepted range: 40 bits (V2).
    pub const CEILING: Self = Self(CEILING_BITS);

    /// `bits` when it lies from the floor to the ceiling.
    ///
    /// # Errors
    ///
    /// [`DifficultyOutOfRange`] otherwise.
    pub const fn new(bits: u8) -> Result<Self, DifficultyOutOfRange> {
        if bits >= FLOOR_BITS && bits <= CEILING_BITS {
            Ok(Self(bits))
        } else {
            Err(DifficultyOutOfRange {
                bits,
                floor: FLOOR_BITS,
                ceiling: CEILING_BITS,
            })
        }
    }

    /// The number of leading zero bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// The difficulty this release grinds its own proof at: the floor, or above it
/// during a raise of the floor, never below it (ADR 0034 section 2.7, V3). A
/// constant of the release, never a setting.
pub const OWN_DIFFICULTY: PowDifficulty = PowDifficulty::FLOOR;

const _: () = assert!(OWN_DIFFICULTY.0 >= FLOOR_BITS && OWN_DIFFICULTY.0 <= CEILING_BITS);

/// A proof that verified (or was ground) for one key at some difficulty. Public
/// bytes: no secret. Built only by [`verify_node_proof`] and
/// [`solve_node_proof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeProof([u8; PROOF_LEN]);

impl NodeProof {
    /// The 9 bytes, version first.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; PROOF_LEN] {
        self.0
    }
}

/// Why a 32-byte Ed25519 public key is not a node key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeKeyRefusal {
    /// The bytes do not decompress to a curve point.
    #[error("the key is not a point of the curve")]
    NotAPoint,
    /// The bytes decode to a point only in a non-canonical form.
    #[error("the key is not the canonical encoding of its point")]
    NonCanonical,
    /// The point has small order (the identity or another torsion point).
    #[error("the key is a point of small order")]
    SmallOrder,
}

/// Why [`solve_node_proof`] found no proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SolveRefusal {
    /// The key is not a node key; no hash was made.
    #[error("the key is refused")]
    Key(#[source] NodeKeyRefusal),
    /// No nonce of the whole 8-byte space gives the difficulty for this key.
    /// ADR 0034 section 2.1 does not guarantee a proof: at 40 bits the chance
    /// that none exists is about `exp(-2^24)`, which no key meets.
    #[error("no nonce gives the difficulty for the key")]
    NoProof,
}

/// Why a proof message was refused, in the order of the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProofRefusal {
    /// Not the one length the version byte fixes (also an empty message).
    #[error("the proof has the wrong length")]
    Length,
    /// A version this release does not know.
    #[error("the proof has an unknown version")]
    UnknownVersion,
    /// The key of the authenticated `PeerId` is not a node key.
    #[error("the proof key is refused")]
    Key(#[source] NodeKeyRefusal),
    /// The digest has fewer leading zero bits than the verifier's difficulty.
    #[error("the proof is below the difficulty")]
    BelowDifficulty,
}

/// Whether `key` is the canonical encoding of a curve point (RFC 8032 section
/// 5.1.3: a reduced `y`, no negative zero) that is not of small order (ADR 0034
/// section 2.4 item 2). Counts one canonical-key check.
///
/// # Errors
///
/// [`NodeKeyRefusal`], the first failing check.
pub fn check_node_key(key: &[u8; 32]) -> Result<(), NodeKeyRefusal> {
    #[cfg(feature = "test-support")]
    crate::work_count::record_canonical_key_check();
    let compressed = CompressedEdwardsY(*key);
    let Some(point) = compressed.decompress_rfc8032() else {
        // The refusal path may pay the second decode that names the cause.
        return Err(if compressed.decompress().is_some() {
            NodeKeyRefusal::NonCanonical
        } else {
            NodeKeyRefusal::NotAPoint
        });
    };
    if point.is_small_order() {
        return Err(NodeKeyRefusal::SmallOrder);
    }
    Ok(())
}

/// Verifies `proof` for `key` at `floor` in the order of ADR 0034 section 2.4:
/// length and version, then the key, then one hash.
///
/// # Errors
///
/// [`ProofRefusal`], the first failing check.
pub fn verify_node_proof(
    key: &[u8; 32],
    proof: &[u8],
    floor: PowDifficulty,
) -> Result<NodeProof, ProofRefusal> {
    verify_bits(key, proof, floor.bits())
}

/// The least nonce from 0 whose digest has `difficulty` leading zero bits, for
/// a key that [`check_node_key`] accepts. Runs for about `2^difficulty` hashes:
/// call it off any loop that must stay responsive.
///
/// # Errors
///
/// [`SolveRefusal::Key`] before any hash, or [`SolveRefusal::NoProof`] when the
/// whole nonce space holds no proof.
pub fn solve_node_proof(
    key: &[u8; 32],
    difficulty: PowDifficulty,
) -> Result<NodeProof, SolveRefusal> {
    check_node_key(key).map_err(SolveRefusal::Key)?;
    solve_bits_wrapping(key, difficulty.bits(), 0).ok_or(SolveRefusal::NoProof)
}

/// The bytes of the hash input before the nonce.
fn header(key: &[u8; KEY_LEN], version: u8) -> [u8; HEADER_LEN] {
    let mut bytes = [0_u8; HEADER_LEN];
    let (label, rest) = bytes.split_at_mut(LABEL.len());
    label.copy_from_slice(LABEL);
    rest[0] = SEPARATOR;
    rest[1] = version;
    rest[2..].copy_from_slice(key);
    bytes
}

/// The digest of the 67-byte input.
fn digest_of(key: &[u8; KEY_LEN], version: u8, nonce: u64) -> [u8; 32] {
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(INPUT_LEN);
    let mut hasher = Sha256::new();
    hasher.update(header(key, version));
    hasher.update(nonce.to_be_bytes());
    hasher.finalize().into()
}

/// The first 8 bytes of `digest` as a number.
fn head_of(digest: &[u8; 32]) -> u64 {
    let mut head = [0_u8; 8];
    head.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(head)
}

/// Whether the first `bits` bits of `head` are zero: the puzzle of ADR 0034
/// section 2.1, shared by the check and the grinder.
fn has_leading_zero_bits(head: u64, bits: u8) -> bool {
    head.leading_zeros() >= u32::from(bits)
}

/// The proof message of `version` and `nonce`.
fn proof_bytes(version: u8, nonce: u64) -> [u8; PROOF_LEN] {
    let mut bytes = [0_u8; PROOF_LEN];
    bytes[0] = version;
    bytes[1..].copy_from_slice(&nonce.to_be_bytes());
    bytes
}

/// The check at any `bits` from 1 to 64; the public API reaches it only with a
/// [`PowDifficulty`]. Only the unit tests of this module call it with less.
fn verify_bits(key: &[u8; KEY_LEN], proof: &[u8], bits: u8) -> Result<NodeProof, ProofRefusal> {
    let Some((&version, body)) = proof.split_first() else {
        return Err(ProofRefusal::Length);
    };
    if version != PROOF_VERSION {
        return Err(ProofRefusal::UnknownVersion);
    }
    let body = <[u8; NONCE_LEN]>::try_from(body).map_err(|_| ProofRefusal::Length)?;
    check_node_key(key).map_err(ProofRefusal::Key)?;
    let nonce = u64::from_be_bytes(body);
    if !has_leading_zero_bits(head_of(&digest_of(key, version, nonce)), bits) {
        return Err(ProofRefusal::BelowDifficulty);
    }
    Ok(NodeProof(proof_bytes(version, nonce)))
}

/// The grinder from `start` upward, then once over the nonces below `start`:
/// the whole 8-byte space, each nonce once. `None` only when no nonce of it
/// gives `bits` zero bits, which no difficulty up to 40 allows.
fn solve_bits_wrapping(key: &[u8; KEY_LEN], bits: u8, start: u64) -> Option<NodeProof> {
    solve_bits_in(key, bits, start..=u64::MAX).or_else(|| {
        let below_start = start.checked_sub(1)?;
        solve_bits_in(key, bits, 0..=below_start)
    })
}

/// The grinder of the tests, which have a proof at every difficulty they use.
#[cfg(test)]
fn solve_bits_from(key: &[u8; KEY_LEN], bits: u8, start: u64) -> NodeProof {
    solve_bits_wrapping(key, bits, start).expect("the nonce space holds a proof")
}

/// The least nonce of `nonces` whose digest has `bits` leading zero bits, or
/// `None` when the range is spent; no key check. It uses the shared first block
/// of ADR 0034 section 2.2: the first block holds the header and the high five
/// nonce bytes and is compressed once per `2^24` attempts; each attempt
/// compresses the second block only, which is the three low nonce bytes and the
/// padding of a 67-byte message.
fn solve_bits_in(key: &[u8; KEY_LEN], bits: u8, nonces: RangeInclusive<u64>) -> Option<NodeProof> {
    let (start, end) = nonces.into_inner();
    let mut first_block = [0_u8; BLOCK_LEN];
    first_block[..HEADER_LEN].copy_from_slice(&header(key, PROOF_VERSION));
    let mut second_block = [0_u8; BLOCK_LEN];
    second_block[SECOND_BLOCK_NONCE_LEN] = 0x80;
    second_block[BLOCK_LEN - 8..].copy_from_slice(&INPUT_BITS.to_be_bytes());
    let low_mask = (1_u64 << SECOND_BLOCK_NONCE_BITS) - 1;
    let (first_high, last_high) = (
        start >> SECOND_BLOCK_NONCE_BITS,
        end >> SECOND_BLOCK_NONCE_BITS,
    );
    for high in first_high..=last_high {
        first_block[HEADER_LEN..].copy_from_slice(&high.to_be_bytes()[SECOND_BLOCK_NONCE_LEN..]);
        let mut after_first_block = SHA256_INITIAL_STATE;
        compress256(&mut after_first_block, &[first_block]);
        let low_from = if high == first_high {
            start & low_mask
        } else {
            0
        };
        let low_to = if high == last_high {
            end & low_mask
        } else {
            low_mask
        };
        for low in low_from..=low_to {
            second_block[..SECOND_BLOCK_NONCE_LEN]
                .copy_from_slice(&low.to_be_bytes()[NONCE_LEN - SECOND_BLOCK_NONCE_LEN..]);
            let mut state = after_first_block;
            compress256(&mut state, &[second_block]);
            let head = (u64::from(state[0]) << 32) + u64::from(state[1]);
            if has_leading_zero_bits(head, bits) {
                let nonce = (high << SECOND_BLOCK_NONCE_BITS) + low;
                return Some(NodeProof(proof_bytes(PROOF_VERSION, nonce)));
            }
        }
    }
    None
}

#[cfg(test)]
mod grinder_tests;
#[cfg(test)]
mod tests;
