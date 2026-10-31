// SPDX-License-Identifier: AGPL-3.0-only
//! The full-answer rule and the naming of blobs (ADR 0025 section 2.8.3,
//! "Paging a capped answer"; card PS-828, criteria 1, 3 and 9).

use std::collections::HashSet;

use pigeon_proto::mailbox_v1::limits::{
    MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES,
};

use super::*;

/// `count` blobs of `length` bytes, each different from the others.
fn distinct_blobs(count: usize, length: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut blob = vec![0_u8; length];
            blob[..8].copy_from_slice(&u64::try_from(index).expect("index").to_be_bytes());
            blob
        })
        .collect()
}

#[test]
fn the_name_of_a_blob_is_the_plain_sha256_of_its_bytes() {
    // FIPS 180-2 appendix B.1: SHA-256("abc"), the vector the node pins too.
    let expected = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(blob_name(b"abc").as_bytes(), &expected);
}

#[test]
fn the_limit_for_bytes_is_the_response_cap_minus_the_largest_blob() {
    assert_eq!(FULL_ANSWER_BLOB_BYTES, 768 * 1024);
    assert_eq!(
        FULL_ANSWER_BLOB_BYTES,
        MAX_GET_RESPONSE_BLOB_BYTES - MAX_BLOB_BYTES
    );
}

#[test]
fn an_answer_one_blob_short_of_the_count_limit_is_not_full() {
    assert!(!answer_is_full(&distinct_blobs(MAX_GET_BLOBS - 1, 16)));
}

#[test]
fn an_answer_of_exactly_the_count_limit_is_full() {
    assert!(answer_is_full(&distinct_blobs(MAX_GET_BLOBS, 16)));
}

#[test]
fn an_answer_above_the_count_limit_is_full() {
    assert!(answer_is_full(&distinct_blobs(MAX_GET_BLOBS + 1, 16)));
}

#[test]
fn an_answer_of_exactly_768_kib_is_not_full() {
    let blobs = vec![vec![0_u8; FULL_ANSWER_BLOB_BYTES / 3]; 3];
    assert_eq!(blobs.iter().map(Vec::len).sum::<usize>(), 768 * 1024);
    assert!(!answer_is_full(&blobs));
}

#[test]
fn an_answer_of_one_byte_over_768_kib_is_full() {
    let mut blobs = vec![vec![0_u8; FULL_ANSWER_BLOB_BYTES / 3]; 3];
    blobs[2].push(0);
    assert!(answer_is_full(&blobs));
}

#[test]
fn a_byte_truncated_answer_of_four_large_blobs_is_full() {
    // The escape of ADR 0025 section 2.8.3: a provisioning and three blobs of
    // 256 KiB are four blobs of 1 MiB, which a count-only rule calls not full.
    let blobs = vec![vec![0_u8; MAX_BLOB_BYTES]; 4];
    assert!(blobs.len() < MAX_GET_BLOBS);
    assert!(answer_is_full(&blobs));
}

#[test]
fn an_empty_answer_is_not_full() {
    assert!(!answer_is_full(&[]));
}

#[test]
fn an_answer_is_split_into_fresh_blobs_and_the_distinct_names_in_ascending_order() {
    let blobs = distinct_blobs(5, 32);
    let mut handed_out = HashSet::new();
    let answer = ReadAnswer::of(blobs.clone(), &mut handed_out);
    assert_eq!(answer.fresh, blobs, "oldest first, as the node sent them");
    let mut expected: Vec<_> = blobs.iter().map(|blob| blob_name(blob)).collect();
    expected.sort();
    assert_eq!(answer.names, expected);
    assert_eq!(handed_out.len(), 5);
}

#[test]
fn two_identical_blobs_have_one_name_and_are_judged_once() {
    let blob = vec![9_u8; 40];
    let mut handed_out = HashSet::new();
    let answer = ReadAnswer::of(vec![blob.clone(), blob.clone()], &mut handed_out);
    assert_eq!(answer.fresh, vec![blob.clone()]);
    assert_eq!(answer.names, vec![blob_name(&blob)]);
}

#[test]
fn a_blob_that_comes_back_is_named_again_but_not_handed_out_again() {
    let blobs = distinct_blobs(3, 32);
    let mut handed_out = HashSet::new();
    let first = ReadAnswer::of(blobs.clone(), &mut handed_out);
    let again = ReadAnswer::of(blobs, &mut handed_out);
    assert_eq!(again.fresh, Vec::<Vec<u8>>::new());
    assert_eq!(again.names, first.names, "all three are still to confirm");
}

#[test]
fn a_new_blob_among_returned_ones_is_the_only_fresh_one() {
    let mut blobs = distinct_blobs(4, 32);
    let mut handed_out = HashSet::new();
    let _ = ReadAnswer::of(blobs[..3].to_vec(), &mut handed_out);
    let answer = ReadAnswer::of(blobs.clone(), &mut handed_out);
    assert_eq!(answer.fresh, vec![blobs.remove(3)]);
    assert_eq!(answer.names.len(), 4);
}

#[test]
fn the_full_flag_counts_blobs_that_were_handed_out_before() {
    // A full answer whose blobs were all judged already (a confirm that failed)
    // is still full: more may follow, and the position of a blob decides nothing.
    let blobs = distinct_blobs(MAX_GET_BLOBS, 16);
    let mut handed_out = HashSet::new();
    let _ = ReadAnswer::of(blobs.clone(), &mut handed_out);
    let again = ReadAnswer::of(blobs, &mut handed_out);
    assert_eq!(again.fresh, Vec::<Vec<u8>>::new());
    assert!(again.full);
}
