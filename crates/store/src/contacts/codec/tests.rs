// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a contact record: each field reads back, and each field the
//! encoder would not write is refused by `decode` alone.

use pigeon_crypto::device_auth::DeviceAuthKey;

use super::super::revoked::RevokedKey;
use super::*;

fn pin(fill: u8) -> IdentityPqPublicKey {
    IdentityPqPublicKey::from_bytes(&[fill; PQ_PUBLIC_KEY_LEN]).expect("2592 bytes")
}

fn record(doc_version: u64, list_version: u64) -> ContactRecord {
    ContactRecord::new(
        pin(7),
        SignedRecord::new(doc_version, vec![1; 40]).expect("record"),
        SignedRecord::new(list_version, vec![2; 30]).expect("record"),
    )
}

fn entry(id: u8) -> RevokedKey {
    (
        DeviceId::new(id).expect("valid id"),
        DeviceAuthKey::generate_for_tests()
            .expect("key")
            .public_key()
            .expect("public"),
    )
}

/// Every key `record` holds, with the `added_at` 1 and no floor.
fn checkpointed(record: ContactRecord) -> ContactRecord {
    let keys = held_keys(&record);
    record
        .with_checkpoint(0, 0, keys.into_iter().map(|key| (key, 1)).collect())
        .expect("one entry per held key")
}

fn held_keys(record: &ContactRecord) -> Vec<DeviceAuthPublicKey> {
    let guard = record
        .reload_guard()
        .map(|guard| guard.allowed().iter().chain(guard.pinned()));
    record
        .revoked_keys()
        .iter()
        .chain(guard.into_iter().flatten())
        .map(|(_, key)| *key)
        .collect()
}

fn with_revoked(count: usize) -> ContactRecord {
    let entries = (0..count)
        .map(|index| entry(u8::try_from(index % 100 + 1).expect("fits")))
        .collect();
    checkpointed(
        record(1, 2)
            .with_revoked_keys(entries)
            .expect("within the cap"),
    )
}

fn encoded(record: &ContactRecord) -> Vec<u8> {
    record.encode().expect("a record this build writes")
}

/// Where the floor sits.
const FLOOR_AT: usize = 1 + 2 * VERSION_LEN;

/// Where the compacted count sits.
const COUNT_OF_THE_FLOOR_AT: usize = FLOOR_AT + VERSION_LEN;

/// Where the revoked key count sits.
const COUNT_AT: usize = HEADER_LEN;

/// Where the first revoked entry sits (the records above carry 40 and 30
/// bytes).
const FIRST_ENTRY_AT: usize = HEADER_LEN + KEY_COUNT_LEN + 40 + 30;

/// Where the `added_at` of the entry that starts at `entry_at` sits.
const fn added_at_of(entry_at: usize) -> usize {
    entry_at + 1 + KEY_LEN
}

fn malformed(bytes: &[u8]) {
    assert_eq!(
        ContactRecord::decode(bytes).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

fn decodes_back(original: &ContactRecord) -> ContactRecord {
    let bytes = encoded(original);
    let decoded = ContactRecord::decode(&bytes).expect("decodes");
    assert!(decoded == *original);
    assert_eq!(encoded(&decoded), bytes, "one record, one encoding");
    decoded
}

#[test]
fn a_record_decodes_to_what_was_encoded_in_the_one_format() {
    let original = record(3, 5);
    assert_eq!(encoded(&original)[0], FORMAT);
    let decoded = decodes_back(&original);
    assert_eq!(decoded.revoked_keys().len(), 0);
    assert!(decoded.reload_guard().is_none());
}

#[test]
fn a_trailing_byte_makes_the_record_malformed() {
    let mut bytes = encoded(&record(1, 1));
    bytes.push(0);
    malformed(&bytes);
}

#[test]
fn a_length_above_the_cap_is_refused_before_it_is_read() {
    let mut bytes = encoded(&record(1, 1));
    let doc_len_at = HEADER_LEN - 2 * LENGTH_LEN;
    let too_long = u32::try_from(MAX_SIGNED_RECORD_BYTES + 1).expect("fits");
    bytes[doc_len_at..doc_len_at + LENGTH_LEN].copy_from_slice(&too_long.to_be_bytes());
    malformed(&bytes);
}

#[test]
fn records_of_the_largest_length_read_back() {
    let largest = ContactRecord::new(
        pin(7),
        SignedRecord::new(1, vec![1; MAX_SIGNED_RECORD_BYTES]).expect("at the cap"),
        SignedRecord::new(2, vec![2; MAX_SIGNED_RECORD_BYTES]).expect("at the cap"),
    );
    let decoded = decodes_back(&largest);
    assert_eq!(
        decoded.identity_doc().bytes().len(),
        MAX_SIGNED_RECORD_BYTES
    );
    assert_eq!(decoded.device_list().bytes().len(), MAX_SIGNED_RECORD_BYTES);
}

#[test]
fn every_format_byte_but_the_one_this_build_writes_is_refused() {
    for format in [0, 1, 2, 3, 4, 6, u8::MAX] {
        for mut bytes in [encoded(&record(1, 2)), encoded(&with_revoked(2))] {
            bytes[0] = format;
            malformed(&bytes);
        }
    }
}

#[test]
fn a_record_with_revoked_keys_decodes_back() {
    let decoded = decodes_back(&with_revoked(3));
    assert_eq!(decoded.revoked_keys().len(), 3);
}

#[test]
fn a_record_with_the_most_revoked_keys_decodes_back() {
    let decoded = decodes_back(&with_revoked(MAX_REVOKED_KEYS));
    assert_eq!(decoded.revoked_keys().len(), MAX_REVOKED_KEYS);
}

#[test]
fn the_same_revoked_keys_in_any_order_are_one_encoding() {
    let entries: Vec<RevokedKey> = (1..=5).map(entry).collect();
    let mut reversed = entries.clone();
    reversed.reverse();
    let forward = checkpointed(record(1, 2).with_revoked_keys(entries).expect("five keys"));
    let backward = checkpointed(record(1, 2).with_revoked_keys(reversed).expect("five keys"));
    assert_eq!(encoded(&forward), encoded(&backward));
}

#[test]
fn a_revoked_count_above_the_cap_or_that_the_record_cannot_hold_is_refused() {
    for count in [3, u16::try_from(MAX_REVOKED_KEYS + 1).expect("fits")] {
        let mut bytes = encoded(&with_revoked(2));
        bytes[COUNT_AT..COUNT_AT + KEY_COUNT_LEN].copy_from_slice(&count.to_be_bytes());
        malformed(&bytes);
    }
}

#[test]
fn a_record_cut_short_or_followed_by_a_byte_is_refused() {
    for original in [with_revoked(2), guarded(2, 2, 2)] {
        let bytes = encoded(&original);
        let mut short = bytes.clone();
        short.pop();
        let mut long = bytes;
        long.push(0);
        malformed(&short);
        malformed(&long);
    }
}

#[test]
fn a_revoked_key_that_is_not_canonical_is_refused() {
    let mut bytes = encoded(&with_revoked(2));
    // The key type byte of the first entry.
    bytes[FIRST_ENTRY_AT + 1] = 0x00;
    malformed(&bytes);
}

#[test]
fn a_revoked_entry_with_a_device_id_out_of_range_is_refused() {
    for device_id in [0, 128] {
        let mut bytes = encoded(&with_revoked(2));
        bytes[FIRST_ENTRY_AT] = device_id;
        malformed(&bytes);
    }
}

#[test]
fn revoked_keys_out_of_order_or_repeated_are_refused() {
    let bytes = encoded(&with_revoked(2));
    let second = FIRST_ENTRY_AT + ENTRY_LEN;
    let mut swapped = bytes.clone();
    swap_entries(&mut swapped, FIRST_ENTRY_AT, second);
    let mut repeated = bytes;
    repeated.copy_within(FIRST_ENTRY_AT..second, second);
    malformed(&swapped);
    malformed(&repeated);
}

// The checkpoint.

#[test]
fn the_floor_the_count_and_each_added_at_read_back_even_above_the_list_version() {
    let (revoked, allowed, pinned) = (entry(4), entry(2), entry(5));
    let original = record(1, 10)
        .with_revoked_keys(vec![revoked])
        .expect("one key")
        .with_reload_guard(vec![allowed], vec![pinned])
        .expect("fits")
        .with_checkpoint(15, 2, vec![(revoked.1, 18), (allowed.1, 3), (pinned.1, 7)])
        .expect("a checkpoint");
    let decoded = decodes_back(&original);
    assert_eq!((decoded.floor(), decoded.compacted_count()), (15, 2));
    assert_eq!(decoded.added_at(&revoked.1), Some(18));
    assert_eq!(decoded.added_at(&allowed.1), Some(3));
    assert_eq!(decoded.added_at(&pinned.1), Some(7));
}

/// A record of one revoked key (`added_at` 16) and one pin (`added_at` 7)
/// under the floor 15, count 1.
fn under_a_floor() -> ContactRecord {
    let (revoked, pinned) = (entry(4), entry(5));
    record(1, 20)
        .with_revoked_keys(vec![revoked])
        .expect("one key")
        .with_reload_guard(Vec::new(), vec![pinned])
        .expect("fits")
        .with_checkpoint(15, 1, vec![(revoked.1, 16), (pinned.1, 7)])
        .expect("a checkpoint")
}

#[test]
fn each_damaged_checkpoint_field_is_refused_alone() {
    let bytes = encoded(&under_a_floor());
    assert!(
        ContactRecord::decode(&bytes).is_ok(),
        "the undamaged record"
    );
    let revoked_added_at = added_at_of(FIRST_ENTRY_AT);
    let pinned_entry = FIRST_ENTRY_AT + ENTRY_LEN + 1 + ALLOWED_COUNT_LEN + KEY_COUNT_LEN;
    let floor = FLOOR_AT..FLOOR_AT + VERSION_LEN;
    let count = COUNT_OF_THE_FLOOR_AT..COUNT_OF_THE_FLOOR_AT + LENGTH_LEN;
    let revoked = revoked_added_at..revoked_added_at + VERSION_LEN;
    let pinned = added_at_of(pinned_entry)..added_at_of(pinned_entry) + VERSION_LEN;
    let cases: [(&str, std::ops::Range<usize>, Vec<u8>); 5] = [
        (
            "a floor of 0 with a count",
            floor.clone(),
            0_u64.to_be_bytes().to_vec(),
        ),
        (
            "a count of 0 with a floor",
            count,
            0_u32.to_be_bytes().to_vec(),
        ),
        (
            "a revoked added_at of 0",
            revoked.clone(),
            0_u64.to_be_bytes().to_vec(),
        ),
        (
            "a pinned added_at of 0",
            pinned,
            0_u64.to_be_bytes().to_vec(),
        ),
        (
            "a revoked key below the floor",
            revoked,
            14_u64.to_be_bytes().to_vec(),
        ),
    ];
    for (case, range, value) in cases {
        let mut damaged = bytes.clone();
        damaged[range].copy_from_slice(&value);
        assert_eq!(
            ContactRecord::decode(&damaged).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed)),
            "{case}"
        );
    }
    let mut floor_at_the_revoked_key = bytes;
    floor_at_the_revoked_key[floor].copy_from_slice(&16_u64.to_be_bytes());
    assert!(
        ContactRecord::decode(&floor_at_the_revoked_key).is_ok(),
        "a revoked key exactly at the floor stays"
    );
}

#[test]
fn a_record_holding_a_key_without_an_added_at_is_not_encoded() {
    let without = record(1, 2)
        .with_revoked_keys(vec![entry(1)])
        .expect("one key");
    assert_eq!(
        without.encode().err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

// The reload guard.

/// A record with `revoked` revoked keys, `allowed` allowed pairs (ids 1 and
/// up) and `pinned` pinned pairs (all under id 50).
fn guarded(revoked: usize, allowed: usize, pinned: usize) -> ContactRecord {
    let last_allowed = u8::try_from(allowed).expect("at most 127");
    let base = if revoked == 0 {
        record(1, 2)
    } else {
        with_revoked(revoked)
    };
    checkpointed(
        base.with_reload_guard(
            (1..=last_allowed).map(entry).collect(),
            (0..pinned).map(|_| entry(50)).collect(),
        )
        .expect("fits"),
    )
}

/// Where the guard byte sits in a record of `revoked` revoked keys.
const fn guard_at(revoked: usize) -> usize {
    FIRST_ENTRY_AT + revoked * ENTRY_LEN
}

/// Where the allowed count sits in a record of `revoked` revoked keys.
const fn allowed_count_at(revoked: usize) -> usize {
    guard_at(revoked) + 1
}

/// Where the pinned count sits.
const fn pinned_count_at(revoked: usize, allowed: usize) -> usize {
    allowed_count_at(revoked) + ALLOWED_COUNT_LEN + allowed * ENTRY_LEN
}

/// `record` with the guard set directly, past the checks of the constructors,
/// written past the checkpoint check, to prove that `decode` refuses what
/// they would.
fn forced(mut record: ContactRecord, allowed: Vec<ReloadPair>, pinned: Vec<ReloadPair>) -> Vec<u8> {
    record.reload_guard = Some(ReloadGuard { allowed, pinned });
    let mut keys = held_keys(&record);
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys.dedup_by_key(|key| key.serialize());
    record.checkpoint =
        HeldCheckpoint::new(0, 0, keys.into_iter().map(|key| (key, 1))).expect("unique keys");
    record.write()
}

/// Swaps the two stored entries that start at `first` and `second`.
fn swap_entries(bytes: &mut [u8], first: usize, second: usize) {
    let copy = bytes[first..first + ENTRY_LEN].to_vec();
    bytes.copy_within(second..second + ENTRY_LEN, first);
    bytes[second..second + ENTRY_LEN].copy_from_slice(&copy);
}

#[test]
fn a_record_with_a_reload_guard_decodes_back_byte_for_byte() {
    let decoded = decodes_back(&guarded(2, 3, 4));
    assert_eq!(decoded.revoked_keys().len(), 2);
    let guard = decoded.reload_guard().expect("a guard");
    assert_eq!((guard.allowed().len(), guard.pinned().len()), (3, 4));
}

#[test]
fn a_guard_may_hold_no_pair_and_is_not_the_absent_guard() {
    for original in [guarded(0, 1, 1), guarded(0, 0, 0)] {
        let decoded = decodes_back(&original);
        assert!(decoded.reload_guard().is_some());
    }
    assert_eq!(encoded(&guarded(0, 0, 0))[guard_at(0)], GUARD);
    assert_eq!(encoded(&record(1, 2))[guard_at(0)], NO_GUARD);
}

#[test]
fn a_guard_byte_other_than_zero_or_one_is_refused() {
    for byte in [2, u8::MAX] {
        let mut bytes = encoded(&record(1, 2));
        bytes[guard_at(0)] = byte;
        malformed(&bytes);
    }
}

#[test]
fn a_guard_with_two_pins_under_one_id_round_trips() {
    let decoded = decodes_back(&guarded(0, 1, 2));
    let pinned = decoded.reload_guard().expect("a guard").pinned();
    assert_eq!(pinned.len(), 2);
    assert_eq!(pinned[0].0, pinned[1].0);
}

#[test]
fn a_record_of_the_most_pairs_decodes_back() {
    let original = guarded(
        MAX_REVOKED_KEYS - 1 - MAX_ALLOWED_PAIRS,
        MAX_ALLOWED_PAIRS,
        1,
    );
    assert_eq!(
        original.revoked_keys().len() + MAX_ALLOWED_PAIRS + 1,
        MAX_REVOKED_KEYS
    );
    decodes_back(&original);
}

#[test]
fn a_guard_count_above_its_cap_is_refused() {
    let bytes = encoded(&guarded(2, 2, 2));
    let mut allowed = bytes.clone();
    allowed[allowed_count_at(2)] = u8::try_from(MAX_ALLOWED_PAIRS + 1).expect("fits");
    let mut pinned = bytes;
    let too_many = u16::try_from(MAX_PINNED_PAIRS + 1).expect("fits");
    pinned[pinned_count_at(2, 2)..pinned_count_at(2, 2) + KEY_COUNT_LEN]
        .copy_from_slice(&too_many.to_be_bytes());
    malformed(&allowed);
    malformed(&pinned);
}

#[test]
fn a_guard_count_the_record_cannot_hold_is_refused() {
    let bytes = encoded(&guarded(2, 2, 2));
    let mut allowed = bytes.clone();
    allowed[allowed_count_at(2)] = 3;
    let mut pinned = bytes;
    let count = u16::try_from(MAX_PINNED_PAIRS).expect("fits");
    pinned[pinned_count_at(2, 2)..pinned_count_at(2, 2) + KEY_COUNT_LEN]
        .copy_from_slice(&count.to_be_bytes());
    malformed(&allowed);
    malformed(&pinned);
}

#[test]
fn allowed_pairs_out_of_order_or_under_one_id_are_refused() {
    let bytes = encoded(&guarded(0, 2, 0));
    let first = allowed_count_at(0) + ALLOWED_COUNT_LEN;
    let second = first + ENTRY_LEN;
    let mut swapped = bytes.clone();
    swap_entries(&mut swapped, first, second);
    let mut one_id = bytes;
    one_id[second] = one_id[first];
    malformed(&swapped);
    malformed(&one_id);
}

#[test]
fn pinned_pairs_out_of_order_or_repeated_are_refused() {
    let bytes = encoded(&guarded(0, 1, 2));
    let first = pinned_count_at(0, 1) + KEY_COUNT_LEN;
    let second = first + ENTRY_LEN;
    let mut swapped = bytes.clone();
    swap_entries(&mut swapped, first, second);
    let mut repeated = bytes;
    repeated.copy_within(first..first + ENTRY_LEN, second);
    malformed(&swapped);
    malformed(&repeated);
}

#[test]
fn a_pair_of_the_guard_with_a_key_that_is_not_canonical_or_an_id_out_of_range_is_refused() {
    let bytes = encoded(&guarded(0, 1, 1));
    let allowed_pair = allowed_count_at(0) + ALLOWED_COUNT_LEN;
    let pinned_pair = pinned_count_at(0, 1) + KEY_COUNT_LEN;
    for pair_at in [allowed_pair, pinned_pair] {
        let mut key = bytes.clone();
        key[pair_at + 1] = 0x00;
        malformed(&key);
        for device_id in [0, 128] {
            let mut id = bytes.clone();
            id[pair_at] = device_id;
            malformed(&id);
        }
    }
}

#[test]
fn a_key_in_two_of_the_three_sets_is_refused() {
    let (shared, other) = (entry(3), entry(4));
    let with_shared = || {
        record(1, 2)
            .with_revoked_keys(vec![shared])
            .expect("one key")
    };
    let revoked_and_allowed = forced(with_shared(), vec![shared], vec![other]);
    let revoked_and_pinned = forced(with_shared(), vec![other], vec![shared]);
    let allowed_and_pinned = forced(record(1, 2), vec![shared], vec![shared]);
    for clashing in [revoked_and_allowed, revoked_and_pinned, allowed_and_pinned] {
        malformed(&clashing);
    }
}

#[test]
fn the_three_sets_together_over_the_entry_cap_are_refused() {
    let at_the_cap = forced(
        with_revoked(MAX_REVOKED_KEYS - 2),
        vec![entry(1)],
        vec![entry(2)],
    );
    let over = forced(
        with_revoked(MAX_REVOKED_KEYS - 1),
        vec![entry(1)],
        vec![entry(2)],
    );
    assert!(ContactRecord::decode(&at_the_cap).is_ok());
    malformed(&over);
}

#[test]
fn a_guard_that_does_not_fit_the_revoked_keys_is_refused_in_either_order() {
    let shared = entry(3);
    let clash = record(1, 2)
        .with_revoked_keys(vec![shared])
        .expect("one key")
        .with_reload_guard(vec![shared], Vec::new());
    let reversed = record(1, 2)
        .with_reload_guard(Vec::new(), vec![shared])
        .expect("a guard")
        .with_revoked_keys(vec![shared]);
    assert_eq!(
        clash.err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
    assert_eq!(
        reversed.err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
    let over = with_revoked(MAX_REVOKED_KEYS).with_reload_guard(Vec::new(), vec![entry(1)]);
    assert_eq!(
        over.err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}
