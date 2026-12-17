// SPDX-License-Identifier: AGPL-3.0-only
//! The grinder against two least nonces found outside this crate (Python 3
//! `hashlib` over the same 67 bytes), whose hashes start with 31 and 32 zero
//! bits: the first 8 bytes of the digest are compared as one number, and these
//! two keys put a one and a zero in the high half of it.

use super::*;

/// A key whose least floor nonce is 514380, with 31 zero bits (the high word of
/// the digest is 1).
const KEY_31_BITS: [u8; 32] = [
    0x72, 0x9c, 0x6f, 0xa3, 0x60, 0x23, 0x35, 0x87, 0x49, 0x10, 0x43, 0x0c, 0xf2, 0x26, 0x87, 0xa6,
    0xb2, 0x0e, 0xf3, 0x21, 0xe2, 0xc6, 0x79, 0x73, 0x02, 0x72, 0x44, 0x3c, 0x2e, 0x5f, 0x83, 0x4a,
];

/// A key whose least floor nonce is 2912785, with 32 zero bits (the high word
/// of the digest is 0).
const KEY_32_BITS: [u8; 32] = [
    0x16, 0x46, 0x02, 0xa1, 0x34, 0x6a, 0x15, 0x0c, 0x0b, 0x0c, 0xe1, 0x1d, 0x05, 0xd0, 0x79, 0xd6,
    0x15, 0x40, 0xb8, 0xb2, 0x28, 0xc1, 0x83, 0x38, 0xd8, 0x0d, 0xb8, 0xd0, 0x65, 0xcd, 0xf0, 0x16,
];

fn nonce_of(proof: &NodeProof) -> u64 {
    u64::from_be_bytes(proof.to_bytes()[1..].try_into().unwrap())
}

#[test]
fn the_grinder_returns_the_least_floor_nonce_of_a_key_with_31_zero_bits() {
    let proof = solve_bits_from(&KEY_31_BITS, 28, 0);
    assert_eq!(nonce_of(&proof), 514_380);
    for bits in [28, 30, 31] {
        assert!(
            verify_bits(&KEY_31_BITS, &proof.to_bytes(), bits).is_ok(),
            "{bits}"
        );
    }
    assert!(verify_bits(&KEY_31_BITS, &proof.to_bytes(), 32).is_err());
}

#[test]
fn the_grinder_returns_the_least_floor_nonce_of_a_key_with_32_zero_bits() {
    let proof = solve_bits_from(&KEY_32_BITS, 28, 0);
    assert_eq!(nonce_of(&proof), 2_912_785);
    for bits in [28, 31, 32] {
        assert!(
            verify_bits(&KEY_32_BITS, &proof.to_bytes(), bits).is_ok(),
            "{bits}"
        );
    }
    assert!(verify_bits(&KEY_32_BITS, &proof.to_bytes(), 33).is_err());
}

/// The nonces of [`KEY_31_BITS`] with at least 6 zero bits that these ranges
/// touch, found outside this crate: 5, 85 and 136 in the first first-block, and
/// 16777231, 16777285 below `2^24 + 100`, 4294967305 and 4294967330 near `2^32`.
fn found_in(nonces: RangeInclusive<u64>) -> Option<u64> {
    solve_bits_in(&KEY_31_BITS, 6, nonces).map(|proof| nonce_of(&proof))
}

#[test]
fn a_range_ends_the_grind_with_none_when_it_holds_no_proof() {
    assert_eq!(found_in(0..=4), None);
    assert_eq!(found_in(6..=84), None);
    let (from, before_from) = (10, 9);
    assert_eq!(found_in(from..=before_from), None);
    assert_eq!(found_in(16_777_211..=16_777_230), None);
    assert_eq!(found_in(4_294_967_291..=4_294_967_304), None);
}

#[test]
fn a_range_returns_the_least_proof_inside_it_and_includes_both_ends() {
    assert_eq!(found_in(0..=5), Some(5));
    assert_eq!(found_in(5..=5), Some(5));
    assert_eq!(found_in(6..=85), Some(85));
    assert_eq!(found_in(86..=u64::MAX), Some(136));
    assert_eq!(found_in(0..=u64::MAX), Some(5));
}

#[test]
fn a_range_crosses_the_first_block_boundaries() {
    assert_eq!(found_in(16_777_211..=16_777_231), Some(16_777_231));
    assert_eq!(found_in(16_777_216..=16_777_231), Some(16_777_231));
    assert_eq!(found_in(16_777_232..=16_777_285), Some(16_777_285));
    assert_eq!(found_in(16_777_232..=16_777_284), None);
    assert_eq!(found_in(4_294_967_291..=4_294_967_305), Some(4_294_967_305));
    assert_eq!(found_in(4_294_967_306..=4_294_967_330), Some(4_294_967_330));
}

/// A head whose first `zeros` bits are zero and whose next bit is one.
fn head_with(zeros: u8) -> u64 {
    1_u64 << (63 - zeros)
}

#[test]
fn the_zero_bit_compare_is_true_at_the_zero_count_and_false_one_above() {
    for zeros in [0, 1, 27, 28, 31, 32, 33, 40, 62, 63] {
        assert!(has_leading_zero_bits(head_with(zeros), zeros), "{zeros}");
        assert!(
            !has_leading_zero_bits(head_with(zeros), zeros + 1),
            "{zeros}"
        );
    }
}

#[test]
fn the_zero_bit_compare_takes_an_all_zero_head_and_refuses_an_all_ones_head() {
    for bits in [1, 28, 40, 64] {
        assert!(has_leading_zero_bits(0, bits), "{bits}");
        assert!(!has_leading_zero_bits(u64::MAX, bits), "{bits}");
    }
}

#[test]
fn the_grinder_wraps_to_zero_once_the_nonces_above_the_start_hold_no_proof() {
    // None of the last 41 nonces of the space is a 6-bit proof for this key
    // (checked outside this crate), so the grind continues from 0.
    for start in [u64::MAX - 3, u64::MAX] {
        let proof = solve_bits_wrapping(&KEY_31_BITS, 6, start);
        assert_eq!(proof.map(|proof| nonce_of(&proof)), Some(5), "{start}");
    }
}

#[test]
fn the_grinder_does_not_wrap_when_the_start_holds_a_proof_above_it() {
    let proof = solve_bits_wrapping(&KEY_31_BITS, 6, 6);
    assert_eq!(proof.map(|proof| nonce_of(&proof)), Some(85));
}
