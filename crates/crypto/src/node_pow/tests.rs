// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the node `PeerId` proof of work (ADR 0034 sections 2.1, 2.2, 2.4,
//! 2.7 and 5), with real SHA-256 and the real point check.
//!
//! Every known answer was computed outside this crate by an independent model:
//! Python 3 `hashlib` for the digests and the least nonces, and an RFC 8032
//! Ed25519 model with the decompress rule of `curve25519-dalek` for the keys.
//! The seeds of the fast keys are `SHA-256(label || i)` with a fixed search
//! label and `i` a big-endian `u32`, kept because their least floor nonce is
//! small, so a real grind at the floor runs in well under a second.
//!
//! Shapes that a generated mutant does not reach, each with the tests that fail
//! on it: the constants (floor, ceiling, own difficulty, length, version); the
//! hash input layout, the nonce order and its carry across the first block;
//! the `>=` of the zero-bit compare; the order of the checks; each half of the
//! key check.

use super::*;
use crate::work_count::{self, WorkCounts};

/// RFC 8032 section 7.1 test 1, the public key.
const RFC_KEY: [u8; 32] = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
/// Fast key i=252: its least floor nonce is 46 665 (exactly 28 zero bits).
const FAST_252: [u8; 32] =
    hex32("055ddcfef55bfcc5c696d28a64f2c3c39863f847dbd20f4c1c8b9562117732ba");
const FAST_252_FLOOR_NONCE: u64 = 46_665;
/// A nonce of key i=252 with 20 zero bits: below the floor.
const FAST_252_BELOW_FLOOR_NONCE: u64 = 371_639;
/// Fast key i=77: its least floor nonce is 1 393 393, exactly 28 zero bits.
const FAST_77: [u8; 32] = hex32("fda3e75da84935e3abf54a8f14d3b43955e628bcd97ccb0859863455bdf6c1d1");
const FAST_77_FLOOR_NONCE: u64 = 1_393_393;
/// Fast key i=34: its least floor nonce 1 817 963 has 29 zero bits.
const FAST_34: [u8; 32] = hex32("b3e873f8517dc80d8334a5630d7b1bb95870f3f23b6bfb4d185312a4c5402b4f");
const FAST_34_FLOOR_NONCE: u64 = 1_817_963;
/// Fast key i=153: least floor nonce 302 386.
const FAST_153: [u8; 32] =
    hex32("a1e3d7cab53d81c8310c7a6bd987e576908644002f587e133e7f4f884c2b6454");
const FAST_153_FLOOR_NONCE: u64 = 302_386;
/// The identity point (order 1), canonical encoding.
const IDENTITY: [u8; 32] =
    hex32("0100000000000000000000000000000000000000000000000000000000000000");
/// The identity with the sign bit set: decompresses (x = -0 = 0), does not re-compress.
const IDENTITY_SIGN_BIT: [u8; 32] =
    hex32("0100000000000000000000000000000000000000000000000000000000000080");
/// A point of order 4 (y = 0).
const ORDER_4: [u8; 32] = hex32("0000000000000000000000000000000000000000000000000000000000000000");
/// A point of order 8.
const ORDER_8: [u8; 32] = hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
/// y = 3 + p: a second encoding of the large-order point whose canonical
/// encoding is [`CANONICAL_TWIN`].
const NON_CANONICAL: [u8; 32] =
    hex32("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
const CANONICAL_TWIN: [u8; 32] =
    hex32("0300000000000000000000000000000000000000000000000000000000000000");

/// The bytes of the hash input are 67: label 25, separator 1, version 1, key 32, nonce 8.
const INPUT_LEN: usize = 67;

const fn hex32(text: &str) -> [u8; 32] {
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

fn proof(version: u8, nonce: u64) -> [u8; PROOF_LEN] {
    let mut bytes = [0_u8; PROOF_LEN];
    bytes[0] = version;
    bytes[1..].copy_from_slice(&nonce.to_be_bytes());
    bytes
}

fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut head = [0_u8; 8];
    head.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(head).leading_zeros()
}

fn difficulty(bits: u8) -> PowDifficulty {
    PowDifficulty::new(bits).unwrap()
}

fn counts(canonical_key_checks: u32, hashed_bytes: usize) -> WorkCounts {
    WorkCounts {
        classical_signature_checks: 0,
        post_quantum_signature_checks: 0,
        canonical_key_checks,
        hashed_bytes,
    }
}

// ---- The values of ADR 0034 section 5 -------------------------------------------

#[test]
fn the_floor_is_28_the_ceiling_40_and_own_difficulty_the_floor() {
    assert_eq!(PowDifficulty::FLOOR.bits(), 28);
    assert_eq!(PowDifficulty::CEILING.bits(), 40);
    assert_eq!(OWN_DIFFICULTY, PowDifficulty::FLOOR);
    assert_eq!(PROOF_LEN, 9);
    assert_eq!(PROOF_VERSION, 0x01);
}

#[test]
fn a_difficulty_is_built_only_from_the_floor_to_the_ceiling() {
    for refused in [0_u8, 1, 27, 41, 64, 255] {
        assert_eq!(
            PowDifficulty::new(refused),
            Err(DifficultyOutOfRange {
                bits: refused,
                floor: 28,
                ceiling: 40
            }),
            "{refused} bits must be refused"
        );
    }
    for taken in [28_u8, 29, 39, 40] {
        assert_eq!(
            PowDifficulty::new(taken).map(PowDifficulty::bits),
            Ok(taken)
        );
    }
}

#[test]
fn the_refusal_of_a_difficulty_names_the_range_and_the_value() {
    assert_eq!(
        PowDifficulty::new(27).map_err(|refusal| refusal.to_string()),
        Err(String::from(
            "a proof-of-work difficulty is 28 to 40 bits, not 27"
        ))
    );
}

// ---- The 67-byte input, big-endian nonce, the least nonce from 0 -----------------

#[test]
fn the_hash_input_is_the_67_byte_layout_of_adr_0034() {
    // Python: sha256(b"pigeon.node-peerid-pow.v1" + b"\x00\x01" + RFC_KEY
    //                + bytes.fromhex("0102030405060708")).hexdigest()
    assert_eq!(
        digest_of(&RFC_KEY, PROOF_VERSION, 0x0102_0304_0506_0708),
        hex32("f597293678330ca592c45aa6e80e4e777d6d4a8b8f94622c2acd2c0253deab72")
    );
    assert_eq!(LABEL.len() + 1 + 1 + 32 + 8, INPUT_LEN);
}

#[test]
fn the_grinder_returns_the_least_nonce_counting_up_from_zero() {
    for (bits, nonce) in [(8_u8, 54_u64), (12, 7_225), (16, 86_797), (20, 649_155)] {
        assert_eq!(
            solve_bits_from(&RFC_KEY, bits, 0).to_bytes(),
            proof(PROOF_VERSION, nonce),
            "least nonce at {bits} bits"
        );
    }
}

#[test]
fn the_grinder_carries_the_nonce_across_the_first_block_boundaries() {
    // The shared first block holds the high 5 nonce bytes and changes every 2^24
    // attempts (ADR 0034 section 2.2); the vectors start a few nonces before
    // 2^24 and before 2^32.
    for (start, nonce) in RFC_BOUNDARY_VECTORS {
        let found = solve_bits_from(&RFC_KEY, 6, start).to_bytes();
        assert_eq!(found, proof(PROOF_VERSION, nonce), "from {start:#x}");
        assert!(leading_zero_bits(&digest_of(&RFC_KEY, PROOF_VERSION, nonce)) >= 6);
    }
}

/// `(start, least nonce at 6 bits from start)` for [`RFC_KEY`], from
/// 2^24 - 5 and from 2^32 - 5.
const RFC_BOUNDARY_VECTORS: [(u64, u64); 2] =
    [(16_777_211, 16_777_272), (4_294_967_291, 4_294_967_357)];

#[test]
fn the_public_grinder_at_the_floor_returns_the_least_floor_nonce() {
    for (key, nonce) in [
        (FAST_252, FAST_252_FLOOR_NONCE),
        (FAST_153, FAST_153_FLOOR_NONCE),
        (FAST_77, FAST_77_FLOOR_NONCE),
    ] {
        assert_eq!(
            solve_node_proof(&key, PowDifficulty::FLOOR).map(NodeProof::to_bytes),
            Ok(proof(PROOF_VERSION, nonce))
        );
    }
}

// ---- d zero bits pass at d and fail at d + 1 -------------------------------------

#[test]
fn a_proof_of_exactly_d_zero_bits_passes_at_d_and_fails_at_d_plus_one() {
    let at_8 = proof(PROOF_VERSION, 54);
    assert_eq!(
        leading_zero_bits(&digest_of(&RFC_KEY, PROOF_VERSION, 54)),
        8
    );
    assert!(verify_bits(&RFC_KEY, &at_8, 8).is_ok());
    assert_eq!(
        verify_bits(&RFC_KEY, &at_8, 9),
        Err(ProofRefusal::BelowDifficulty)
    );
}

#[test]
fn a_floor_proof_of_exactly_28_bits_verifies_at_the_floor_and_not_at_29() {
    let exact = proof(PROOF_VERSION, FAST_77_FLOOR_NONCE);
    assert_eq!(
        leading_zero_bits(&digest_of(&FAST_77, PROOF_VERSION, FAST_77_FLOOR_NONCE)),
        28
    );
    assert_eq!(
        verify_node_proof(&FAST_77, &exact, PowDifficulty::FLOOR).map(NodeProof::to_bytes),
        Ok(exact)
    );
    assert_eq!(
        verify_node_proof(&FAST_77, &exact, difficulty(29)),
        Err(ProofRefusal::BelowDifficulty)
    );
}

#[test]
fn a_29_bit_proof_verifies_at_29() {
    let proof = proof(PROOF_VERSION, FAST_34_FLOOR_NONCE);
    assert!(verify_node_proof(&FAST_34, &proof, difficulty(29)).is_ok());
    assert_eq!(
        verify_node_proof(&FAST_34, &proof, difficulty(30)),
        Err(ProofRefusal::BelowDifficulty)
    );
}

#[test]
fn a_proof_below_the_floor_is_refused_after_one_hash() {
    let below = proof(PROOF_VERSION, FAST_252_BELOW_FLOOR_NONCE);
    work_count::reset();
    assert_eq!(
        verify_node_proof(&FAST_252, &below, PowDifficulty::FLOOR),
        Err(ProofRefusal::BelowDifficulty)
    );
    assert_eq!(work_count::take(), counts(1, INPUT_LEN));
}

#[test]
fn the_proof_of_one_key_is_refused_for_another_key() {
    let of_252 = proof(PROOF_VERSION, FAST_252_FLOOR_NONCE);
    assert!(verify_node_proof(&FAST_252, &of_252, PowDifficulty::FLOOR).is_ok());
    assert_eq!(
        verify_node_proof(&FAST_153, &of_252, PowDifficulty::FLOOR),
        Err(ProofRefusal::BelowDifficulty)
    );
}

// ---- Length and version before the key, the key before the hash -------------------

#[test]
fn every_length_but_nine_is_refused_before_the_key_and_the_hash() {
    let valid = proof(PROOF_VERSION, FAST_252_FLOOR_NONCE);
    let mut long = vec![PROOF_VERSION; 65_536];
    long[1..PROOF_LEN].copy_from_slice(&valid[1..]);
    let ten = [valid.as_slice(), &[0]].concat();
    let cases: [&[u8]; 5] = [&[], &valid[..1], &valid[..8], &ten, &long];
    for message in cases {
        work_count::reset();
        assert_eq!(
            verify_node_proof(&FAST_252, message, PowDifficulty::FLOOR),
            Err(ProofRefusal::Length),
            "length {}",
            message.len()
        );
        assert_eq!(work_count::take(), counts(0, 0), "length {}", message.len());
    }
}

#[test]
fn an_unknown_version_is_refused_before_the_key_and_the_hash() {
    for version in [0x00_u8, 0x02, 0x7f, 0xff] {
        let message = proof(version, FAST_252_FLOOR_NONCE);
        work_count::reset();
        assert_eq!(
            verify_node_proof(&FAST_252, &message, PowDifficulty::FLOOR),
            Err(ProofRefusal::UnknownVersion),
            "version {version:#04x}"
        );
        assert_eq!(work_count::take(), counts(0, 0));
    }
}

#[test]
fn an_unknown_version_of_another_length_is_refused_before_the_key_and_the_hash() {
    for message in [[0x02_u8; 8].as_slice(), [0x02_u8; 10].as_slice()] {
        work_count::reset();
        assert!(matches!(
            verify_node_proof(&FAST_252, message, PowDifficulty::FLOOR),
            Err(ProofRefusal::UnknownVersion | ProofRefusal::Length)
        ));
        assert_eq!(work_count::take(), counts(0, 0));
    }
}

#[test]
fn a_valid_proof_costs_one_key_check_and_one_67_byte_hash() {
    let valid = proof(PROOF_VERSION, FAST_252_FLOOR_NONCE);
    work_count::reset();
    assert!(verify_node_proof(&FAST_252, &valid, PowDifficulty::FLOOR).is_ok());
    assert_eq!(work_count::take(), counts(1, INPUT_LEN));
}

// ---- Each half of the key check, refused before the hash -------------------------

#[test]
fn a_second_encoding_of_a_large_order_point_is_refused_before_the_hash() {
    // The hash half would pass: the nonce was ground for these exact bytes.
    assert!(leading_zero_bits(&digest_of(&NON_CANONICAL, PROOF_VERSION, 153)) >= 8);
    assert_eq!(check_node_key(&CANONICAL_TWIN), Ok(()));
    // `curve25519-dalek` may refuse y >= p in its decompress (then the kind is
    // `NotAPoint`); either way the key is refused before the hash. The half of
    // the check that only the re-compress compare holds is killed by
    // `the_identity_with_a_sign_bit_is_refused_as_non_canonical`.
    work_count::reset();
    assert!(matches!(
        verify_bits(&NON_CANONICAL, &proof(PROOF_VERSION, 153), 8),
        Err(ProofRefusal::Key(
            NodeKeyRefusal::NonCanonical | NodeKeyRefusal::NotAPoint
        ))
    ));
    assert_eq!(work_count::take(), counts(1, 0));
    // The canonical twin with its own nonce passes the same check.
    assert!(verify_bits(&CANONICAL_TWIN, &proof(PROOF_VERSION, 117), 8).is_ok());
}

#[test]
fn the_identity_with_a_sign_bit_is_refused_as_non_canonical() {
    // Decompresses (x = -0 = 0) to the identity: only the re-compress compare
    // tells it from the canonical identity, and it runs before the small-order
    // test, so the kind is `NonCanonical`.
    assert!(leading_zero_bits(&digest_of(&IDENTITY_SIGN_BIT, PROOF_VERSION, 8)) >= 8);
    assert_eq!(
        verify_bits(&IDENTITY_SIGN_BIT, &proof(PROOF_VERSION, 8), 8),
        Err(ProofRefusal::Key(NodeKeyRefusal::NonCanonical))
    );
}

#[test]
fn small_order_keys_are_refused_before_the_hash() {
    for (key, nonce, name) in [
        (IDENTITY, 141_u64, "identity"),
        (ORDER_4, 192, "order 4"),
        (ORDER_8, 509, "order 8"),
    ] {
        assert!(
            leading_zero_bits(&digest_of(&key, PROOF_VERSION, nonce)) >= 8,
            "{name}"
        );
        work_count::reset();
        assert_eq!(
            verify_bits(&key, &proof(PROOF_VERSION, nonce), 8),
            Err(ProofRefusal::Key(NodeKeyRefusal::SmallOrder)),
            "{name}"
        );
        assert_eq!(work_count::take(), counts(1, 0), "{name}");
    }
}

#[test]
fn check_node_key_takes_real_keys_and_refuses_each_bad_shape_with_one_check() {
    for key in [RFC_KEY, FAST_252, FAST_77, CANONICAL_TWIN] {
        work_count::reset();
        assert_eq!(check_node_key(&key), Ok(()));
        assert_eq!(work_count::take(), counts(1, 0));
    }
    assert!(matches!(
        check_node_key(&NON_CANONICAL),
        Err(NodeKeyRefusal::NonCanonical | NodeKeyRefusal::NotAPoint)
    ));
    assert_eq!(
        check_node_key(&IDENTITY_SIGN_BIT),
        Err(NodeKeyRefusal::NonCanonical)
    );
    assert_eq!(check_node_key(&IDENTITY), Err(NodeKeyRefusal::SmallOrder));
    assert_eq!(check_node_key(&ORDER_4), Err(NodeKeyRefusal::SmallOrder));
    assert_eq!(check_node_key(&ORDER_8), Err(NodeKeyRefusal::SmallOrder));
}

#[test]
fn a_y_coordinate_that_is_not_on_the_curve_is_not_a_point() {
    // y = 2: (y^2 - 1) / (d y^2 + 1) is not a square, so no x exists.
    let not_a_point = hex32("0200000000000000000000000000000000000000000000000000000000000000");
    assert_eq!(check_node_key(&not_a_point), Err(NodeKeyRefusal::NotAPoint));
}

#[test]
fn the_grinder_refuses_a_bad_key_before_any_hash() {
    for key in [IDENTITY, ORDER_8, NON_CANONICAL] {
        work_count::reset();
        assert!(solve_node_proof(&key, PowDifficulty::FLOOR).is_err());
        assert_eq!(work_count::take(), counts(1, 0));
    }
}
