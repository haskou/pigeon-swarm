// SPDX-License-Identifier: AGPL-3.0-only
//! The revoked keys of a contact: format, growth, the cap and the refusal to drop one.

use super::support::{
    ALICE_SEED, Holding, Profile, account_of, contact, edited, revoked_key, stored, stored_format,
    with_revoked,
};
use pigeon_crypto::identity_pq::PQ_PUBLIC_KEY_LEN;
use pigeon_store::contacts::{MAX_REVOKED_KEYS, RevokedKey, load, replace};
use pigeon_store::error::{ContactError, StoreError};

#[test]
fn revoked_keys_load_back_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys = [revoked_key(2), revoked_key(3)];
    let held = with_revoked(contact(&pin, (2, b"doc v2"), (6, b"list v6")), &keys);
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    assert_eq!(loaded.revoked_keys().len(), 2);
    assert!(keys.iter().all(|key| loaded.revoked_keys().contains(key)));
    assert_eq!(stored_format(&profile, &alice), 6);
}

#[test]
fn a_contact_with_no_revoked_key_is_stored_in_the_one_format() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (1, b"doc"), (6, b"list v6")),
    )
    .unwrap();

    assert_eq!(stored_format(&profile, &alice), 6);
}

#[test]
fn a_contact_written_with_no_revoked_key_is_replaced_by_one_that_has_some() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let plain = contact(&pin, (1, b"doc"), (6, b"list v6"));
    replace(&profile.database, &alice, None, &plain).unwrap();
    let learned = with_revoked(plain.clone(), &[revoked_key(2)]);

    // Same records, a key added: the compare-and-swap still matches the
    // bytes of the record with none, and the store accepts a record that only
    // grew a key.
    replace(&profile.database, &alice, Some(&plain), &learned).unwrap();

    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn a_newer_list_may_add_keys_and_keeps_the_ones_it_had() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (first_key, second_key) = (revoked_key(2), revoked_key(3));
    let first = with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &[first_key]);
    replace(&profile.database, &alice, None, &first).unwrap();
    let second = with_revoked(
        contact(&pin, (1, b"doc"), (7, b"list v7")),
        &[first_key, second_key],
    );

    replace(&profile.database, &alice, Some(&first), &second).unwrap();

    assert!(stored(&profile.database, &alice) == second);
}

#[test]
fn a_contact_may_grow_its_revoked_keys_while_the_device_list_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (first_key, second_key) = (revoked_key(2), revoked_key(3));
    let first = with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &[first_key]);
    replace(&profile.database, &alice, None, &first).unwrap();
    let grown = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[first_key, second_key],
    );

    replace(&profile.database, &alice, Some(&first), &grown).unwrap();

    assert!(stored(&profile.database, &alice) == grown);
}

#[test]
fn a_stale_read_cannot_overwrite_a_contact_that_learned_a_key_meanwhile() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let read = contact(&pin, (1, b"doc"), (6, b"list v6"));
    replace(&profile.database, &alice, None, &read).unwrap();
    let learned = with_revoked(read.clone(), &[revoked_key(2)]);
    replace(&profile.database, &alice, Some(&read), &learned).unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&read),
        &contact(&pin, (1, b"doc"), (7, b"list v7")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn a_replacement_that_drops_a_revoked_key_is_refused_whatever_the_list_version() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (kept, forgotten) = (revoked_key(2), revoked_key(3));
    let learned = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[kept, forgotten],
    );
    replace(&profile.database, &alice, None, &learned).unwrap();

    // The same list, a newer list, and a newer list that holds another key
    // in place of the forgotten one.
    let shrunk = [
        with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &[kept]),
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        with_revoked(contact(&pin, (1, b"doc"), (7, b"list v7")), &[kept]),
        contact(&pin, (1, b"doc"), (7, b"list v7")),
        with_revoked(
            contact(&pin, (1, b"doc"), (7, b"list v7")),
            &[kept, revoked_key(4)],
        ),
    ];
    for newer in &shrunk {
        assert_eq!(
            replace(&profile.database, &alice, Some(&learned), newer),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert!(stored(&profile.database, &alice) == learned);
}

#[test]
fn a_newer_identity_doc_cannot_drop_a_revoked_key() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let learned = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[revoked_key(2)],
    );
    replace(&profile.database, &alice, None, &learned).unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&learned),
        &contact(&pin, (2, b"doc v2"), (6, b"list v6")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactNotNewer))
    );
}

#[test]
fn more_revoked_keys_than_the_cap_make_no_state_and_nothing_is_written() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_revoked(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[revoked_key(2)],
    );
    replace(&profile.database, &alice, None, &held).unwrap();
    let keys: Vec<RevokedKey> = (0..=MAX_REVOKED_KEYS).map(|_| revoked_key(1)).collect();

    let outcome = Holding::revoking(keys).on(contact(&pin, (1, b"doc"), (7, b"list v7")));

    assert_eq!(
        outcome.err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
    assert!(stored(&profile.database, &alice) == held);
}

#[test]
fn the_most_revoked_keys_can_be_stored() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys: Vec<RevokedKey> = (0..MAX_REVOKED_KEYS).map(|_| revoked_key(1)).collect();
    let held = with_revoked(contact(&pin, (1, b"doc"), (6, b"list v6")), &keys);
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    assert_eq!(
        stored(&profile.database, &alice).revoked_keys().len(),
        MAX_REVOKED_KEYS
    );
}

#[test]
fn a_stored_record_with_a_revoked_count_above_the_cap_is_malformed() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_revoked(contact(&pin, (1, b"doc"), (2, b"list")), &[revoked_key(2)]);
    replace(&profile.database, &alice, None, &held).unwrap();
    // Format, two versions, the floor, the compacted count, the pin, two
    // lengths, then the two-byte count.
    let count_at = 1 + 8 + 8 + 8 + 4 + PQ_PUBLIC_KEY_LEN + 4 + 4;
    edited(&profile, &alice, |record| {
        record[count_at..count_at + 2]
            .copy_from_slice(&u16::try_from(MAX_REVOKED_KEYS + 1).unwrap().to_be_bytes());
    });

    assert_eq!(
        load(&profile.database, &alice).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

#[test]
fn a_stored_revoked_key_that_is_not_canonical_is_malformed() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = with_revoked(contact(&pin, (1, b"doc"), (2, b"list")), &[revoked_key(2)]);
    replace(&profile.database, &alice, None, &held).unwrap();
    // The record ends with the entry (device id, key, `added_at`) and the
    // guard byte.
    edited(&profile, &alice, |record| {
        let type_byte_at = record.len() - 1 - 8 - 33;
        record[type_byte_at] = 0;
    });

    assert_eq!(
        load(&profile.database, &alice).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

// The reload guard (ADR 0011 section 2.6, merge list, point 5)
