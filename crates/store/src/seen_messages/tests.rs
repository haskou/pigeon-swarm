// SPDX-License-Identifier: AGPL-3.0-only
//! The point lookup and the owed ranges over rows that are not what the writer writes: a value of
//! another length or format, an entry in both forms. A lookup of such a row is an error, never
//! "not seen".

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::device::DeviceId;

use super::*;
use crate::database::Database;
use crate::error::SeenMessageError;

const ACCOUNT: AccountBytes = [0x0A; ACCOUNT_ID_LEN];

fn database() -> (tempfile::TempDir, Database) {
    let (_, key, _) = crate::test_fixture::real_keys("seen lookup unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &key);
    (directory, database)
}

fn id(number: u8) -> MessageId {
    MessageId::from_bytes([number; MESSAGE_ID_LEN])
}

fn lookup(database: &Database, number: u8) -> Result<Option<Seen>, StoreError> {
    database.transaction(|transaction| lookup_bytes(transaction, &ACCOUNT, &id(number)))
}

fn plant(database: &Database, form: Form, number: u8, value: &[u8]) {
    RawRecords::put(
        database,
        &names::entry_name(form, &ACCOUNT, &id(number)),
        value,
    )
    .expect("plant");
}

fn is_malformed(result: &Result<Option<Seen>, StoreError>) -> bool {
    matches!(
        result,
        Err(StoreError::SeenMessage(
            SeenMessageError::SeenMessageMalformed
        ))
    )
}

fn owed_value(first_seen: u64) -> Vec<u8> {
    record::encode_owed(&OwedAck::new(
        first_seen,
        [9; DEVICE_ADDRESS_HASH_LEN],
        DeviceId::new(4).expect("device"),
    ))
    .to_vec()
}

#[test]
fn a_shown_value_of_any_other_length_or_format_is_malformed_never_not_seen() {
    let (_directory, database) = database();
    let valid = record::encode_shown(5);
    for length in (0..=12).filter(|length| *length != valid.len()) {
        plant(&database, Form::Shown, 1, &vec![0x01; length]);
        assert!(is_malformed(&lookup(&database, 1)), "length {length}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        let mut value = valid;
        value[0] = format;
        plant(&database, Form::Shown, 1, &value);
        assert!(is_malformed(&lookup(&database, 1)), "format {format}");
    }
}

#[test]
fn an_owed_value_of_any_other_length_or_format_is_malformed_never_not_seen() {
    let (_directory, database) = database();
    let valid = owed_value(5);
    for length in (0..=46).filter(|length| *length != valid.len()) {
        plant(&database, Form::Owed, 1, &vec![0x01; length]);
        assert!(is_malformed(&lookup(&database, 1)), "length {length}");
    }
    for format in (0..=u8::MAX).filter(|format| *format != 0x01) {
        let mut value = valid.clone();
        value[0] = format;
        plant(&database, Form::Owed, 1, &value);
        assert!(is_malformed(&lookup(&database, 1)), "format {format}");
    }
    let mut value = valid;
    value[41] = 0;
    plant(&database, Form::Owed, 1, &value);
    assert!(is_malformed(&lookup(&database, 1)), "device id 0");
}

#[test]
fn an_entry_in_both_forms_is_malformed_even_when_each_value_is_valid() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &record::encode_shown(5));
    plant(&database, Form::Owed, 1, &owed_value(5));
    assert!(is_malformed(&lookup(&database, 1)));
}

/// The rows of one entry that a range read of both forms of the account meets.
fn scan_account(database: &Database) -> Scanned {
    database
        .transaction(|transaction| {
            scan_forms_in(transaction, |form| {
                range_of_prefix(&names::account_prefix(form, &ACCOUNT))
            })
        })
        .expect("scan")
}

#[test]
fn a_range_read_that_meets_an_entry_in_both_forms_keeps_the_owed_row_and_deletes_the_shown_one() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &record::encode_shown(5));
    plant(&database, Form::Owed, 1, &owed_value(6));
    plant(&database, Form::Shown, 2, &record::encode_shown(7));

    let scanned = scan_account(&database);

    assert_eq!(scanned.removed, 1);
    let kept: Vec<(Form, u64)> = scanned
        .rows
        .iter()
        .map(|row| (row.form, row.first_seen))
        .collect();
    assert_eq!(kept, [(Form::Shown, 7), (Form::Owed, 6)]);
    assert!(matches!(lookup(&database, 1), Ok(Some(Seen::Owed(_)))));
}

#[test]
fn the_rebuild_counts_an_entry_that_was_in_both_forms_once() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &record::encode_shown(5));
    plant(&database, Form::Owed, 1, &owed_value(5));

    database.transaction(counters::rebuild_in).expect("rebuild");

    let counts = database
        .transaction(|transaction| counters::read_in(transaction, &ACCOUNT))
        .expect("counts");
    assert_eq!((counts.sender, counts.total), (1, 1));
    assert!(matches!(lookup(&database, 1), Ok(Some(Seen::Owed(_)))));
}

#[test]
fn a_malformed_entry_is_not_confused_with_a_valid_one_of_another_id() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &[0x01]);
    plant(&database, Form::Shown, 2, &record::encode_shown(7));
    assert!(is_malformed(&lookup(&database, 1)));
    assert_eq!(
        lookup(&database, 2),
        Ok(Some(Seen::Shown { first_seen: 7 }))
    );
    assert_eq!(lookup(&database, 3), Ok(None));
}

#[test]
fn an_insert_over_a_malformed_entry_is_an_error_and_writes_nothing() {
    let (_directory, database) = database();
    plant(&database, Form::Shown, 1, &[0x01]);
    let value = record::encode_shown(5);
    let result = database
        .transaction(|transaction| insert_in(transaction, &ACCOUNT, &id(1), Form::Shown, &value));
    assert_eq!(
        result,
        Err(StoreError::SeenMessage(
            SeenMessageError::SeenMessageMalformed
        ))
    );
    assert_eq!(
        RawRecords::get(&database, &names::counter_name(&ACCOUNT)).expect("read"),
        None
    );
}

#[test]
fn a_settle_or_an_owe_of_a_malformed_entry_is_an_error_and_changes_nothing() {
    let (_directory, database) = database();
    let account = *pigeon_crypto::mothers::account_keys_a()
        .expect("keys")
        .account_id();
    let bytes = *account.as_bytes();
    let owed_name = names::entry_name(Form::Owed, &bytes, &id(1));
    let shown_name = names::entry_name(Form::Shown, &bytes, &id(2));
    RawRecords::put(&database, &owed_name, &[0x01, 2]).expect("plant");
    RawRecords::put(&database, &shown_name, &[0x01, 2]).expect("plant");
    let malformed = Err(StoreError::SeenMessage(
        SeenMessageError::SeenMessageMalformed,
    ));
    assert_eq!(
        database.transaction(|transaction| settle_in(transaction, &account, &id(1))),
        malformed
    );
    assert_eq!(
        database.transaction(|transaction| owe_in(
            transaction,
            &account,
            &id(2),
            [1; DEVICE_ADDRESS_HASH_LEN],
            DeviceId::new(1).expect("device")
        )),
        malformed
    );
    assert!(
        RawRecords::get(&database, &owed_name)
            .expect("read")
            .is_some()
    );
    assert!(
        RawRecords::get(&database, &shown_name)
            .expect("read")
            .is_some()
    );
}

#[test]
fn the_owed_range_deletes_a_malformed_entry_and_lists_the_valid_ones() {
    let (_directory, database) = database();
    let account = pigeon_crypto::mothers::account_keys_a().expect("keys");
    let account = *account.account_id();
    let bytes = *account.as_bytes();
    let planted = |number: u8, value: &[u8]| {
        RawRecords::put(
            &database,
            &names::entry_name(Form::Owed, &bytes, &id(number)),
            value,
        )
        .expect("plant");
    };
    planted(1, &owed_value(5));
    planted(2, &[0x01, 2, 3]);
    planted(3, &owed_value(6));
    let listed = database
        .transaction(|transaction| owed_in(transaction, &account))
        .expect("owed");
    let ids: Vec<_> = listed.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec![id(1), id(3)]);
    assert_eq!(
        RawRecords::get(&database, &names::entry_name(Form::Owed, &bytes, &id(2))).expect("read"),
        None
    );
}
