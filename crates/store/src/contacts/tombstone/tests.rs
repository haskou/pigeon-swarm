// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a tombstone: what a contact record keeps of itself, every byte of the stored
//! form, and each value the reader refuses before or after it reads a field.

use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use pigeon_crypto::mothers::device_auth_public_key;

use super::*;
use crate::contacts::SignedRecord;
use crate::test_fixture::{Holding, account_a};

/// Where the version of the `IdentityDoc` sits.
const DOC_VERSION_AT: usize = 1;
/// Where the version of the `DeviceList` sits.
const LIST_VERSION_AT: usize = DOC_VERSION_AT + VERSION_LEN;
/// Where the checkpoint floor sits.
const FLOOR_AT: usize = LIST_VERSION_AT + VERSION_LEN;
/// Where the compacted count sits.
const COMPACTED_AT: usize = FLOOR_AT + VERSION_LEN;
/// Where the count of revoked keys sits.
const COUNT_AT: usize = COMPACTED_AT + 4;
/// Where the first revoked key sits.
const FIRST_AT: usize = COUNT_AT + 2;

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).expect("valid id")
}

fn contact(doc_version: u64, list_version: u64) -> ContactRecord {
    ContactRecord::new(
        &account_a(),
        IdentityPqPublicKey::from_bytes(&[7; PQ_PUBLIC_KEY_LEN]).expect("2592 bytes"),
        SignedRecord::new(doc_version, vec![1; 40]).expect("record"),
        SignedRecord::new(list_version, vec![2; 30]).expect("record"),
    )
}

/// A contact that revokes `count` fresh keys, each added at `added_at`, below the floor 0.
fn revoking(count: usize, added_at: u64) -> ContactRecord {
    let revoked: Vec<RevokedKey> = (0..count)
        .map(|index| {
            (
                id(u8::try_from(index % 100 + 1).unwrap()),
                device_auth_public_key(),
            )
        })
        .collect();
    let entries = revoked.iter().map(|(_, key)| (*key, added_at)).collect();
    Holding::revoking(revoked)
        .checkpoint(0, 0, entries)
        .on(contact(3, 9))
        .expect("within the cap")
}

fn tombstone_of(record: &ContactRecord) -> Tombstone {
    Tombstone::of(record).expect("a tombstone of a stored contact")
}

#[test]
fn a_tombstone_keeps_the_versions_the_floor_and_the_revoked_keys_with_their_added_at() {
    let record = revoking(2, 4);
    let tombstone = tombstone_of(&record);

    assert_eq!(tombstone.identity_doc_version(), 3);
    assert_eq!(tombstone.device_list_version(), 9);
    assert_eq!(tombstone.floor(), 0);
    assert_eq!(tombstone.compacted_count(), 0);
    assert_eq!(tombstone.revoked_keys(), record.revoked_keys());
    for (_, key) in record.revoked_keys() {
        assert_eq!(tombstone.added_at(key), Some(4));
    }
    assert_eq!(tombstone.added_at(&device_auth_public_key()), None);
}

#[test]
fn a_tombstone_drops_the_reload_guard_and_its_added_at_entries() {
    let revoked = (id(1), device_auth_public_key());
    let pinned = (id(2), device_auth_public_key());
    let record = Holding::revoking(vec![revoked])
        .guard(Vec::new(), vec![pinned])
        .checkpoint(0, 0, vec![(revoked.1, 5), (pinned.1, 6)])
        .on(contact(1, 2))
        .expect("an entry per held key");

    let tombstone = tombstone_of(&record);

    assert_eq!(tombstone.revoked_keys(), &[revoked]);
    assert_eq!(tombstone.added_at(&pinned.1), None);
    assert!(Tombstone::decode(&tombstone.encode(), &account_a()).expect("reads") == tombstone);
}

#[test]
fn the_stored_form_is_the_layout_byte_for_byte() {
    let tombstone = tombstone_of(&revoking(1, 4));
    let (device_id, key) = tombstone.revoked_keys()[0];

    let mut expected = vec![0x01];
    expected.extend_from_slice(&3_u64.to_be_bytes());
    expected.extend_from_slice(&9_u64.to_be_bytes());
    expected.extend_from_slice(&0_u64.to_be_bytes());
    expected.extend_from_slice(&0_u32.to_be_bytes());
    expected.extend_from_slice(&1_u16.to_be_bytes());
    expected.push(device_id.get());
    expected.extend_from_slice(&key.serialize());
    expected.extend_from_slice(&4_u64.to_be_bytes());

    assert_eq!(tombstone.encode(), expected);
}

#[test]
fn the_stored_length_is_31_plus_42_per_revoked_key() {
    for count in [0, 1, 2, 5] {
        assert_eq!(
            tombstone_of(&revoking(count, 1)).encode().len(),
            31 + 42 * count,
            "{count} keys"
        );
    }
}

#[test]
fn the_cap_is_the_length_of_a_tombstone_with_the_most_revoked_keys() {
    assert_eq!(MAX_TOMBSTONE_BYTES, 31 + 42 * 1024);
    assert_eq!(MAX_TOMBSTONE_BYTES, 43_039);
    let largest = tombstone_of(&revoking(MAX_REVOKED_KEYS, 1)).encode();
    assert_eq!(largest.len(), MAX_TOMBSTONE_BYTES);
    assert!(Tombstone::decode(&largest, &account_a()).is_ok());
}

#[test]
fn a_tombstone_with_a_floor_reads_back_its_floor_and_count() {
    let kept = (id(1), device_auth_public_key());
    let record = Holding::revoking(vec![kept])
        .checkpoint(5, 3, vec![(kept.1, 6)])
        .on(contact(1, 2))
        .expect("above the floor");

    let read = Tombstone::decode(&tombstone_of(&record).encode(), &account_a()).expect("reads");

    assert_eq!((read.floor(), read.compacted_count()), (5, 3));
    assert_eq!(read.added_at(&kept.1), Some(6));
}

fn stored(count: usize) -> Vec<u8> {
    tombstone_of(&revoking(count, 4)).encode()
}

fn refused(value: &[u8]) {
    assert_eq!(
        Tombstone::decode(value, &account_a()).err(),
        Some(malformed()),
        "{} bytes",
        value.len()
    );
}

#[test]
fn a_value_over_the_cap_is_refused_before_any_field_is_read() {
    let mut over = stored(0);
    over.resize(MAX_TOMBSTONE_BYTES + 1, 0);
    refused(&over);
}

#[test]
fn an_empty_value_and_another_format_byte_are_refused() {
    refused(&[]);
    for format in [0x00, 0x02, 0x05, 0xFF] {
        let mut value = stored(1);
        value[0] = format;
        refused(&value);
    }
}

#[test]
fn a_value_cut_short_or_followed_by_a_byte_is_refused() {
    let whole = stored(2);
    for cut in [1, 10, FIRST_AT, whole.len() - 1] {
        refused(&whole[..cut]);
    }
    let mut trailing = whole;
    trailing.push(0);
    refused(&trailing);
}

#[test]
fn a_count_that_the_value_cannot_hold_or_that_passes_the_cap_is_refused() {
    let mut too_many = stored(1);
    too_many[COUNT_AT..FIRST_AT].copy_from_slice(&2_u16.to_be_bytes());
    refused(&too_many);
    let mut too_few = stored(2);
    too_few[COUNT_AT..FIRST_AT].copy_from_slice(&1_u16.to_be_bytes());
    refused(&too_few);
    let mut over_the_cap = stored(0);
    over_the_cap[COUNT_AT..FIRST_AT]
        .copy_from_slice(&u16::try_from(MAX_REVOKED_KEYS + 1).unwrap().to_be_bytes());
    refused(&over_the_cap);
}

#[test]
fn a_device_id_of_zero_or_a_key_that_is_not_canonical_is_refused() {
    let mut zero_id = stored(1);
    zero_id[FIRST_AT] = 0;
    refused(&zero_id);
    let mut other_type = stored(1);
    other_type[FIRST_AT + 1] ^= 0xFF;
    refused(&other_type);
}

#[test]
fn keys_that_are_not_strictly_ascending_are_refused() {
    let whole = stored(2);
    let (first, second) = (
        whole[FIRST_AT..FIRST_AT + ENTRY_LEN].to_vec(),
        whole[FIRST_AT + ENTRY_LEN..].to_vec(),
    );
    let mut swapped = whole[..FIRST_AT].to_vec();
    swapped.extend_from_slice(&second);
    swapped.extend_from_slice(&first);
    assert_ne!(swapped, whole, "the two keys differ");
    refused(&swapped);
    let mut repeated = whole[..FIRST_AT].to_vec();
    repeated.extend_from_slice(&first);
    repeated.extend_from_slice(&first);
    refused(&repeated);
}

#[test]
fn an_added_at_of_zero_is_refused() {
    let mut value = stored(1);
    let at = FIRST_AT + 1 + KEY_LEN;
    value[at..at + VERSION_LEN].copy_from_slice(&0_u64.to_be_bytes());
    refused(&value);
}

#[test]
fn a_floor_and_a_count_that_are_not_paired_are_refused() {
    let mut floor_only = stored(0);
    floor_only[FLOOR_AT..COMPACTED_AT].copy_from_slice(&5_u64.to_be_bytes());
    refused(&floor_only);
    let mut count_only = stored(0);
    count_only[COMPACTED_AT..COUNT_AT].copy_from_slice(&1_u32.to_be_bytes());
    refused(&count_only);
}

#[test]
fn a_revoked_key_added_below_the_floor_is_refused() {
    let mut value = stored(1);
    value[FLOOR_AT..COMPACTED_AT].copy_from_slice(&5_u64.to_be_bytes());
    value[COMPACTED_AT..COUNT_AT].copy_from_slice(&1_u32.to_be_bytes());
    // The key was added at 4, below the floor 5: the floor revokes it, so it is held twice.
    refused(&value);
}

#[test]
fn the_versions_are_read_back_as_stored() {
    let mut value = stored(0);
    value[DOC_VERSION_AT..LIST_VERSION_AT].copy_from_slice(&u64::MAX.to_be_bytes());
    value[LIST_VERSION_AT..FLOOR_AT].copy_from_slice(&0_u64.to_be_bytes());
    let read = Tombstone::decode(&value, &account_a()).expect("any version is a version");
    assert_eq!(read.identity_doc_version(), u64::MAX);
    assert_eq!(read.device_list_version(), 0);
}

fn database() -> (tempfile::TempDir, Database) {
    let (_, database_key, _) = crate::test_fixture::real_keys("tombstone unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &database_key);
    (directory, database)
}

#[test]
fn a_stored_tombstone_reads_back_and_a_damaged_one_is_refused_not_taken_for_none() {
    let (_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    assert!(load_tombstone(&database, &account).expect("none").is_none());

    let name = tombstone_name(&account);
    RawRecords::put(&database, &name, &stored(1)).expect("stored");
    let read = load_tombstone(&database, &account).expect("reads back");
    assert_eq!(read.expect("held").revoked_keys().len(), 1);

    let mut damaged = stored(1);
    damaged.push(0);
    RawRecords::put(&database, &name, &damaged).expect("stored");
    assert!(matches!(
        load_tombstone(&database, &account),
        Err(StoreError::Contact(ContactError::ContactTombstoneMalformed))
    ));
}

#[test]
fn a_tombstone_that_does_not_read_back_refuses_the_first_write_and_is_never_taken_for_none() {
    let (_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    let mut damaged = stored(1);
    damaged.push(0);
    RawRecords::put(&database, &tombstone_name(&account), &damaged).expect("stored");

    let outcome = crate::contacts::replace(&database, &account, None, &contact(1, 1));

    assert_eq!(outcome, Err(malformed()));
    assert_eq!(database.get(&record_name(&account)).expect("read"), None);
    let kept = database.get(&tombstone_name(&account)).expect("read");
    assert_eq!(kept.as_deref().map(Vec::as_slice), Some(damaged.as_slice()));
}

#[test]
fn a_first_write_reports_whether_a_tombstone_is_held_and_is_refused_below_its_versions() {
    let (_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    let admitted = |record: &ContactRecord| {
        database.transaction(|transaction| admit_first_write(transaction, &account, record))
    };
    assert_eq!(admitted(&contact(1, 1)), Ok(false));

    RawRecords::put(&database, &tombstone_name(&account), &stored(0)).expect("stored");
    assert_eq!(admitted(&contact(3, 9)), Ok(true));
    assert_eq!(
        admitted(&contact(2, 9)),
        Err(StoreError::Contact(ContactError::ContactNotNewer))
    );
}
