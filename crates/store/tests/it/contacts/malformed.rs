// SPDX-License-Identifier: AGPL-3.0-only
//! A stored record that is not what the store writes is malformed and is never replaced.

use super::support::{ALICE_SEED, Edit, Profile, account_of, contact, edited, record_name};
use pigeon_crypto::identity_pq::PQ_PUBLIC_KEY_LEN;
use pigeon_store::contacts;
use pigeon_store::contacts::{MAX_SIGNED_RECORD_BYTES, load, replace};
use pigeon_store::error::{ContactError, StoreError};

#[test]
fn a_record_that_is_not_what_the_store_writes_is_malformed() {
    let (alice, pin) = account_of(ALICE_SEED);
    let edits: [(&str, Edit); 10] = [
        ("unknown format", |record| record[0] = 7),
        ("format 5, before the username", |record| record[0] = 5),
        ("format 1, before the checkpoint", |record| record[0] = 1),
        ("format 2, never assigned", |record| record[0] = 2),
        ("format 3, before the checkpoint", |record| record[0] = 3),
        ("format 4, before the checkpoint", |record| record[0] = 4),
        ("truncated", |record| {
            record.pop();
        }),
        ("trailing byte", |record| record.push(0)),
        ("empty", Vec::clear),
        ("record length over the cap", |record| {
            let length_at = 1 + 8 + 8 + 8 + 4 + 1 + PQ_PUBLIC_KEY_LEN;
            record[length_at..length_at + 4].copy_from_slice(
                &u32::try_from(MAX_SIGNED_RECORD_BYTES + 1)
                    .unwrap()
                    .to_be_bytes(),
            );
        }),
    ];
    for (what, edit) in edits {
        let profile = Profile::new();
        replace(
            &profile.database,
            &alice,
            None,
            &contact(&pin, (1, b"doc"), (1, b"list")),
        )
        .unwrap();
        edited(&profile, &alice, edit);

        assert_eq!(
            load(&profile.database, &alice).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed)),
            "{what}"
        );
    }
}

#[test]
fn a_malformed_stored_record_is_not_replaced() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = contact(&pin, (1, b"doc"), (1, b"list"));
    replace(&profile.database, &alice, None, &held).unwrap();
    edited(&profile, &alice, |record| record.push(0));
    let damaged = profile
        .database
        .get(&record_name(&alice))
        .unwrap()
        .unwrap()
        .to_vec();

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&held),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_eq!(
        profile
            .database
            .get(&record_name(&alice))
            .unwrap()
            .unwrap()
            .to_vec(),
        damaged
    );
}

#[test]
fn an_empty_signed_record_cannot_be_built() {
    assert_eq!(
        contacts::SignedRecord::new(1, Vec::new()).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}

// Revoked keys
