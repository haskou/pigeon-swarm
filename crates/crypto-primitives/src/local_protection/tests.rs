// SPDX-License-Identifier: AGPL-3.0-only
//! The record keys, tags and the record-set sum against the known answers of
//! `crates/crypto/tests/vectors/record_tag_kat.txt`, which
//! `record_tag_kat_openssl.sh` computes with OpenSSL and Python outside this
//! crate.

use super::*;
use crate::test_support::{assert_zeroize_on_drop, unhex};

/// A row of `record_tag_kat.txt`.
fn kat(key: &str) -> [u8; MAC_LEN] {
    let text = include_str!("../../../crypto/tests/vectors/record_tag_kat.txt");
    let prefix = format!("{key} = ");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    unhex(value)
}

/// `count` bytes `first`, `first + 1`, ...
fn counting<const N: usize>(first: u8) -> [u8; N] {
    std::array::from_fn(|index| first.wrapping_add(u8::try_from(index).expect("small")))
}

/// The keys of the vector database key `80 81 .. 9f`.
fn vector_keys() -> RecordKeys {
    record_keys(&counting::<KEY_LEN>(0x80)).expect("hkdf")
}

/// Record one of the vectors: `record.one`, sequence 7, "the first value".
fn tag_one(keys: &RecordKeys) -> [u8; MAC_LEN] {
    keys.tag("record.one", 7, b"the first value").expect("tag")
}

/// Record two of the vectors: `record.two`, sequence 0x0102030405060708, the
/// counting bytes `00 01 ..` (300 bytes).
fn tag_two(keys: &RecordKeys) -> [u8; MAC_LEN] {
    keys.tag("record.two", 0x0102_0304_0506_0708, &counting_value())
        .expect("tag")
}

fn counting_value() -> Vec<u8> {
    (0..300_u16).map(|index| index.to_le_bytes()[0]).collect()
}

#[test]
fn the_record_keys_are_the_two_hkdf_expands_of_the_database_key() {
    let keys = vector_keys();
    assert_eq!(keys.tag_key.expose(), &kat("record-tag-key"));
    assert_eq!(keys.set_key.expose(), &kat("record-set-key"));
}

#[test]
fn a_tag_is_the_hmac_of_the_length_prefixed_name_the_sequence_and_the_value() {
    let keys = vector_keys();
    assert_eq!(tag_one(&keys), kat("record-tag-one"));
    assert_eq!(tag_two(&keys), kat("record-tag-two"));
}

/// The length prefix of the name: `ab` with `c` and `a` with `bc` have the
/// same name || value bytes and still two tags, each its OpenSSL answer.
#[test]
fn the_name_length_prefix_keeps_a_name_and_a_value_apart() {
    let keys = vector_keys();
    let ab_c = keys.tag("ab", 1, b"c").expect("tag");
    let a_bc = keys.tag("a", 1, b"bc").expect("tag");
    assert_eq!(ab_c, kat("record-tag-ab-c"));
    assert_eq!(a_bc, kat("record-tag-a-bc"));
    assert_ne!(ab_c, a_bc);
}

#[test]
fn a_tag_verifies_for_its_record_only() {
    let keys = vector_keys();
    let tag = tag_one(&keys);
    keys.verify("record.one", 7, b"the first value", &tag)
        .expect("its own record");
    let refused = Err(RecordError::Mismatch);
    assert_eq!(
        keys.verify("record.onf", 7, b"the first value", &tag),
        refused,
        "name"
    );
    assert_eq!(
        keys.verify("record.one", 8, b"the first value", &tag),
        refused,
        "sequence"
    );
    assert_eq!(
        keys.verify("record.one", 7, b"the first valuf", &tag),
        refused,
        "value"
    );
    assert_eq!(
        keys.verify("record.one", 7, b"the first valu", &tag),
        refused,
        "shorter value"
    );
    let mut flipped = tag;
    flipped[31] ^= 1;
    assert_eq!(
        keys.verify("record.one", 7, b"the first value", &flipped),
        refused,
        "tag"
    );
}

/// The keys of another database key neither make nor verify the tag.
#[test]
fn a_tag_of_another_database_key_does_not_verify() {
    let other = record_keys(&counting::<KEY_LEN>(0x81)).expect("hkdf");
    let tag = tag_one(&vector_keys());
    assert_ne!(tag_one(&other), tag);
    assert_eq!(
        other.verify("record.one", 7, b"the first value", &tag),
        Err(RecordError::Mismatch)
    );
}

#[test]
fn the_element_of_a_tag_is_its_hmac_under_the_record_set_key() {
    let keys = vector_keys();
    assert_eq!(
        keys.element(&tag_one(&keys)).expect("element"),
        kat("record-element-one")
    );
    assert_eq!(
        keys.element(&tag_two(&keys)).expect("element"),
        kat("record-element-two")
    );
}

/// `S` of two records is the sum of their elements mod 2^256 (little-endian),
/// in either order; the Python answer carries across limbs.
#[test]
fn the_sum_of_two_records_is_the_sum_of_their_elements_in_any_order() {
    let keys = vector_keys();
    let (one, two) = (tag_one(&keys), tag_two(&keys));
    let mut forward = [0_u8; MAC_LEN];
    keys.add(&mut forward, &one).expect("add");
    assert_eq!(forward, kat("record-element-one"), "one element");
    keys.add(&mut forward, &two).expect("add");
    assert_eq!(forward, kat("record-set-sum-one-two"));
    let mut backward = [0_u8; MAC_LEN];
    keys.add(&mut backward, &two).expect("add");
    keys.add(&mut backward, &one).expect("add");
    assert_eq!(backward, forward);
}

/// `remove` subtracts: from the empty set it gives `-e mod 2^256`, and it
/// undoes an `add`.
#[test]
fn removing_an_element_subtracts_it_and_undoes_its_add() {
    let keys = vector_keys();
    let (one, two) = (tag_one(&keys), tag_two(&keys));
    let mut sum = [0_u8; MAC_LEN];
    keys.remove(&mut sum, &two).expect("remove");
    assert_eq!(sum, kat("record-set-sum-minus-two"));
    keys.add(&mut sum, &two).expect("add");
    assert_eq!(sum, [0_u8; MAC_LEN], "back to empty");
    keys.add(&mut sum, &one).expect("add");
    keys.add(&mut sum, &two).expect("add");
    keys.remove(&mut sum, &two).expect("remove");
    assert_eq!(sum, kat("record-element-one"));
}

/// Unlike XOR, an element added twice does not cancel out.
#[test]
fn an_element_added_twice_does_not_cancel_out() {
    let keys = vector_keys();
    let one = tag_one(&keys);
    let mut sum = [0_u8; MAC_LEN];
    keys.add(&mut sum, &one).expect("add");
    keys.add(&mut sum, &one).expect("add");
    assert_ne!(sum, [0_u8; MAC_LEN]);
    let mut single = [0_u8; MAC_LEN];
    keys.add(&mut single, &one).expect("add");
    assert_ne!(sum, single);
}

/// The carry runs through every limb and out of the top one (mod 2^256), and
/// the incoming carry adds one.
#[test]
fn the_sum_carries_through_every_limb_and_wraps_at_two_to_the_256() {
    let mut sum = [0xff_u8; MAC_LEN];
    let mut one = [0_u8; MAC_LEN];
    one[0] = 1;
    add_with_carry(&mut sum, &one, false);
    assert_eq!(sum, [0; MAC_LEN], "all ones plus one wraps to zero");
    let mut sum = [0_u8; MAC_LEN];
    sum[..LIMB_LEN].fill(0xff);
    add_with_carry(&mut sum, &[0; MAC_LEN], true);
    let mut expected = [0_u8; MAC_LEN];
    expected[LIMB_LEN] = 1;
    assert_eq!(
        sum, expected,
        "the incoming carry crosses into the second limb"
    );
    let mut sum = [0_u8; MAC_LEN];
    add_with_carry(&mut sum, &[0; MAC_LEN], false);
    assert_eq!(sum, [0; MAC_LEN], "no carry adds nothing");
}

/// Each error says its reason in words and carries no byte.
#[test]
fn every_record_error_says_its_reason() {
    assert_eq!(
        RecordError::Mismatch.to_string(),
        "the record tag does not verify"
    );
    assert_eq!(
        RecordError::NameTooLong.to_string(),
        "the record name is too long to be tagged"
    );
    assert_eq!(
        RecordError::Internal.to_string(),
        "an internal record key step failed"
    );
}

/// The `ZeroizeOnDrop` marker of the keys is bound to their field types.
#[test]
fn the_record_keys_zeroize_on_drop() {
    type Fields = (Secret<[u8; KEY_LEN]>, Secret<[u8; KEY_LEN]>);
    const _: fn(RecordKeys) -> Fields = |RecordKeys { tag_key, set_key }| (tag_key, set_key);
    assert_zeroize_on_drop::<Secret<[u8; KEY_LEN]>>();
    assert_zeroize_on_drop::<RecordKeys>();
    assert_eq!(size_of::<RecordKeys>(), 2 * size_of::<usize>());
}
