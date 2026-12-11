// SPDX-License-Identifier: AGPL-3.0-only
//! The pending rows only a unit test can plant, on a real `SQLCipher` profile: a row that is not
//! the canonical text of its name is never returned and is deleted by the read of its address, a
//! name with no canonical account is deleted by the account listing, and a drop deletes a
//! malformed name with no finished record.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::DropReason;
use pigeon_crypto::mothers;

use super::super::names::pending_name;
use super::super::pending::MAX_PENDING_VALUE_BYTES;
use super::super::test_support::{Profile, address_of, id};
use super::super::{drop_address_in, queued_accounts};
use super::*;
use crate::database::Database;

const NOW: u64 = 1_800_000_000;

fn plant(database: &Database, name: &str, value: &[u8]) {
    RawRecords::put(database, name, value).unwrap();
}

fn keep_text(database: &Database, address: &SessionRecordAddress, byte: u8) {
    let copy = PendingCopy::new(id(byte), NOW, 4, vec![1]).unwrap();
    database
        .transaction(|transaction| {
            keep_pending_in(
                transaction,
                &OutboxSettings::default(),
                &[(address.clone(), copy)],
            )
        })
        .unwrap();
}

fn pending_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.p.v1.").unwrap().len()
}

type Damage = fn(Vec<u8>) -> Vec<u8>;

const DAMAGES: [(&str, Damage); 6] = [
    ("another format byte", |mut value| {
        value[0] = 2;
        value
    }),
    ("a trailing byte", |mut value| {
        value.push(0);
        value
    }),
    ("an oversized value", |mut value| {
        value.resize(MAX_PENDING_VALUE_BYTES + 1, 0);
        value
    }),
    ("a sequence that differs from the name", |mut value| {
        value[1 + 16 + 7] = 9;
        value
    }),
    ("an id that differs from the name", |mut value| {
        value[1] ^= 0xFF;
        value
    }),
    ("an empty value", |_| Vec::new()),
];

#[test]
fn every_malformed_form_is_never_returned_and_is_deleted_with_the_honest_text_kept() {
    let device = address_of(1, mothers::device_auth_public_key());
    for (what, damage) in DAMAGES {
        let profile = Profile::new();
        keep_text(&profile.database, &device, 1);
        keep_text(&profile.database, &device, 2);
        let name = pending_name(&device, 0, &id(1));
        let good = profile.database.get(&name).unwrap().unwrap().to_vec();
        plant(&profile.database, &name, &damage(good));

        let read = pending_of_address(&profile.database, &device).unwrap();

        assert_eq!(read.copies.len(), 1, "{what}");
        assert_eq!(read.copies[0].id(), &id(2), "{what}");
        assert_eq!(read.malformed_deleted, 1, "{what}");
        assert_eq!(pending_rows(&profile.database), 1, "{what}");
    }
}

#[test]
fn a_value_stored_under_the_name_of_another_sequence_is_deleted_and_never_returned() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    keep_text(&profile.database, &device, 1);
    let honest = pending_name(&device, 0, &id(1));
    let value = profile.database.get(&honest).unwrap().unwrap().to_vec();
    let moved = pending_name(&device, 5, &id(1));
    plant(&profile.database, &moved, &value);

    let read = pending_of_address(&profile.database, &device).unwrap();

    assert_eq!((read.copies.len(), read.malformed_deleted), (1, 1));
    assert_eq!(pending_rows(&profile.database), 1);
    assert_eq!(profile.database.get(&moved).unwrap(), None);
}

#[test]
fn a_name_that_is_not_canonical_in_the_range_of_an_address_is_deleted_by_its_read() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    keep_text(&profile.database, &device, 1);
    let junk = format!(
        "outbox.p.v1.{}.not-a-sequence.{}",
        device.as_str(),
        "ab".repeat(16)
    );
    plant(&profile.database, &junk, b"junk");

    let read = pending_of_address(&profile.database, &device).unwrap();

    assert_eq!((read.copies.len(), read.malformed_deleted), (1, 1));
    assert_eq!(profile.database.get(&junk).unwrap(), None);
}

#[test]
fn a_name_with_no_canonical_account_is_deleted_by_the_account_listing() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    keep_text(&profile.database, &device, 1);
    for junk in ["outbox.p.v1.short", "outbox.p.v1.ZZ.1.2"] {
        plant(&profile.database, junk, b"x");
    }

    let held = queued_accounts(&profile.database).unwrap();

    assert_eq!((held.malformed_deleted, held.len()), (2, 1));
    assert_eq!(pending_rows(&profile.database), 1);
}

#[test]
fn a_drop_deletes_a_malformed_pending_name_in_its_range_with_no_finished_record() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    keep_text(&profile.database, &device, 1);
    let junk = format!("outbox.p.v1.{}.not-an-id", device.as_str());
    plant(&profile.database, &junk, b"junk");

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &OutboxSettings::default(),
                &device,
                DropReason::Revoked,
                NOW,
            )
        })
        .unwrap();

    assert_eq!(removed, 2);
    assert_eq!(pending_rows(&profile.database), 0);
    assert_eq!(
        profile
            .database
            .names_with_prefix("outbox.t.v1.")
            .unwrap()
            .len(),
        1,
        "one finished record, for the canonical text only"
    );
}
