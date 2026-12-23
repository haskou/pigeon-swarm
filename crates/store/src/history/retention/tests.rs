// SPDX-License-Identifier: AGPL-3.0-only
//! The setting record and the chunk against rows only a unit test can plant: a malformed record
//! is off for the prune and an error for the getter, a damaged window changes nothing, and a
//! counter in another format is never believed. The behaviour through the public API is in
//! `tests/it/history/retention.rs`.

use pigeon_core::history::retention::SkipReason;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers::{self, Account};

use super::*;
use crate::database::Database;
use crate::history::counter::Tallies;
use crate::history::tests::confirmed;
use crate::history::{Cursor, mark_read_in, page, record_received};
use crate::test_fixture::real_keys;

/// The time of the prune: no test here has an outbox row.
const NOW: u64 = 1_800_000_000;

struct Fixture {
    _directory: tempfile::TempDir,
    database: Database,
}

fn fixture() -> Fixture {
    let (_, key, _) = real_keys("retention unit test password");
    let directory = tempfile::tempdir().unwrap();
    let database = Database::create(&directory.path().join("profile.db"), &key).unwrap();
    Fixture {
        _directory: directory,
        database,
    }
}

fn account() -> AccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

fn setting(rows: u32) -> RetentionSetting {
    RetentionSetting::new(rows).unwrap()
}

fn store_setting(database: &Database, setting: Option<RetentionSetting>) {
    database
        .transaction(|transaction| set_retention(transaction, setting))
        .unwrap();
}

fn plant(database: &Database, name: &str, value: &[u8]) {
    RawRecords::put(database, name, value).unwrap();
}

fn stored(database: &Database, name: &str) -> Option<Vec<u8>> {
    database.get(name).unwrap().map(|value| value.to_vec())
}

fn send_rows(database: &Database, count: u64) {
    database
        .transaction(|transaction| {
            for time in 0..count {
                crate::history::record_sent(
                    transaction,
                    &HistorySettings::default(),
                    &account(),
                    time,
                    format!("row {time}").as_bytes(),
                    &crate::history::SentRow::to_one_device(),
                )?;
            }
            Ok::<(), StoreError>(())
        })
        .unwrap();
}

/// What a row with a `text_len` byte text adds to its scopes: the row and the pointer of a send to
/// one device.
fn sent_bytes(text_len: usize) -> u64 {
    pigeon_core::history::charge::sent_row_bytes(crate::history::record::value_len(text_len), 1)
}

fn chunk(database: &Database) -> Result<PruneStep, StoreError> {
    database.transaction(|transaction| {
        prune_chunk_in(
            transaction,
            &account(),
            &mut PruneRun::new(OutboxSettings::default(), NOW),
        )
    })
}

fn names(database: &Database) -> Vec<String> {
    database.names_with_prefix("history.").unwrap()
}

fn malformed_error() -> StoreError {
    HistoryError::HistoryMalformed.into()
}

#[test]
fn the_record_is_five_bytes_the_format_and_the_count_big_endian() {
    assert_eq!(encode(setting(100)).to_vec(), [0x01, 0, 0, 0, 100]);
    assert_eq!(encode(setting(100_000)).to_vec(), [0x01, 0, 1, 0x86, 0xA0]);
    assert_eq!(decode(&encode(setting(4_321))), Ok(setting(4_321)));
}

#[test]
fn the_reader_refuses_another_length_format_or_count() {
    let with = |format: u8, rows: u32| [&[format][..], &rows.to_be_bytes()].concat();
    assert_eq!(decode(&with(0x01, 100)), Ok(setting(100)));
    assert_eq!(decode(&with(0x01, 100_000)), Ok(setting(100_000)));
    for (what, value) in [
        ("99", with(0x01, 99)),
        ("100 001", with(0x01, 100_001)),
        ("0", with(0x01, 0)),
        ("the largest u32", with(0x01, u32::MAX)),
        ("another format", with(0x02, 100)),
        ("format 0", with(0x00, 100)),
        ("four bytes", with(0x01, 100)[..4].to_vec()),
        ("six bytes", [with(0x01, 100), vec![0]].concat()),
        ("no bytes", Vec::new()),
    ] {
        assert_eq!(decode(&value), Err(malformed_error()), "{what}");
    }
}

#[test]
fn no_record_is_off_and_a_record_round_trips_and_is_removed_by_off() {
    let fixture = fixture();
    let database = &fixture.database;
    assert_eq!(retention(database), Ok(None));

    store_setting(database, Some(setting(250)));
    assert_eq!(
        stored(database, RETENTION_NAME),
        Some(vec![1, 0, 0, 0, 250])
    );
    assert_eq!(retention(database), Ok(Some(setting(250))));

    store_setting(database, Some(setting(100)));
    assert_eq!(retention(database), Ok(Some(setting(100))));

    store_setting(database, None);
    assert_eq!(stored(database, RETENTION_NAME), None);
    assert_eq!(retention(database), Ok(None));
    store_setting(database, None);
    assert_eq!(retention(database), Ok(None), "off twice is still off");
}

#[test]
fn a_malformed_record_is_reported_by_the_getter_and_replaced_by_a_setting() {
    let fixture = fixture();
    let database = &fixture.database;
    plant(database, RETENTION_NAME, &[1, 0, 0, 0, 5]);
    assert_eq!(retention(database), Err(malformed_error()));

    store_setting(database, Some(setting(100)));

    assert_eq!(retention(database), Ok(Some(setting(100))));
}

#[test]
fn a_malformed_record_is_off_for_the_prune_and_no_row_is_deleted() {
    for bad in [
        vec![1, 0, 0, 0, 5],
        vec![2, 0, 0, 0, 100],
        vec![1, 0, 0],
        vec![],
    ] {
        let fixture = fixture();
        let database = &fixture.database;
        send_rows(database, 150);
        plant(database, RETENTION_NAME, &bad);
        let before: Vec<_> = names(database)
            .iter()
            .map(|name| (name.clone(), stored(database, name)))
            .collect();

        assert_eq!(chunk(database), Ok(PruneStep::Off), "{bad:?}");

        let after: Vec<_> = names(database)
            .iter()
            .map(|name| (name.clone(), stored(database, name)))
            .collect();
        assert_eq!(after, before, "{bad:?}");
    }
}

#[test]
fn with_retention_off_the_chunk_deletes_nothing_and_a_conversation_with_no_row_skips() {
    let fixture = fixture();
    let database = &fixture.database;
    send_rows(database, 150);
    assert_eq!(chunk(database), Ok(PruneStep::Off));
    assert_eq!(
        names(database).len(),
        150 + 150 + 2,
        "rows, pointers, counter and total"
    );

    store_setting(database, Some(setting(100)));
    let other = *mothers::account_keys_b().unwrap().account_id();
    assert_eq!(
        database.transaction(|transaction| prune_chunk_in(
            transaction,
            &other,
            &mut PruneRun::new(OutboxSettings::default(), NOW),
        )),
        Ok(PruneStep::Skipped(SkipReason::WithinSetting))
    );
}

#[test]
fn a_chunk_moves_low_and_the_sums_and_leaves_next_and_the_rows_above() {
    let fixture = fixture();
    let database = &fixture.database;
    send_rows(database, 130);
    store_setting(database, Some(setting(100)));
    let value_bytes: u64 = (0..130_u64)
        .map(|n| sent_bytes(format!("row {n}").len()))
        .sum();
    let first_30: u64 = (0..30_u64)
        .map(|n| sent_bytes(format!("row {n}").len()))
        .sum();

    assert_eq!(chunk(database), Ok(PruneStep::Pruned { rows: 30 }));

    let held = counter::read(&fixture.database, account().as_bytes()).unwrap();
    let expected = Tallies {
        low: 30,
        next: 130,
        value_bytes: value_bytes - first_30,
        last_ms: 129,
        read: 30,
        unread: 0,
    };
    assert_eq!(
        held,
        Counter::checked(expected, *account().as_bytes()).unwrap(),
        "low, the sum and the place below low move, the time of row 129 and the account stay"
    );
    assert_eq!(
        stored(database, names::TOTAL_NAME),
        Some(total::encode(Usage::new(100, value_bytes - first_30)).to_vec())
    );
    assert_eq!(
        chunk(database),
        Ok(PruneStep::Skipped(SkipReason::WithinSetting))
    );
}

/// Writes 130 rows, of which every third is a sent one, marks the conversation as read up to the
/// row at `last_read`, and prunes the 30 lowest: the place and the unread count left.
fn pruned_after_a_mark(last_read: u64) -> (u64, u64) {
    let fixture = fixture();
    let database = &fixture.database;
    let token = confirmed(&Account::of(mothers::provisioning_a()));
    let settings = HistorySettings::default();
    database
        .transaction(|transaction| {
            for index in 0..130 {
                if index % 3 == 0 {
                    let sent = crate::history::SentRow::to_one_device();
                    crate::history::record_sent(
                        transaction,
                        &settings,
                        &account(),
                        index,
                        b"mine",
                        &sent,
                    )?;
                } else {
                    let id = RowId::fresh();
                    record_received(transaction, &settings, &token, index, id, b"theirs")?;
                }
            }
            Ok::<_, StoreError>(())
        })
        .unwrap();
    let last = page(database, &account(), Some(Cursor::new(last_read + 1)), 1).unwrap();
    let place = last.messages()[0].place();
    database
        .transaction(|transaction| mark_read_in(transaction, &account(), place))
        .unwrap();
    store_setting(database, Some(setting(100)));

    assert_eq!(chunk(database), Ok(PruneStep::Pruned { rows: 30 }));

    let held = counter::read(database, account().as_bytes()).unwrap();
    (held.read(), held.unread())
}

#[test]
fn a_prune_below_the_place_keeps_the_count() {
    // Of the rows 39 to 129, 31 are sent: 60 received ones are left.
    assert_eq!(pruned_after_a_mark(38), (39, 60));
    assert_eq!(pruned_after_a_mark(29), (30, 66), "up to the place");
}

#[test]
fn a_prune_past_the_place_moves_it_to_low_and_drops_the_deleted_messages_from_the_count() {
    // Of the rows 30 to 129, 34 are sent.
    assert_eq!(pruned_after_a_mark(8), (30, 66));
}

#[test]
fn a_missing_row_in_the_range_is_damage_and_nothing_changes() {
    let fixture = fixture();
    let database = &fixture.database;
    send_rows(database, 150);
    store_setting(database, Some(setting(100)));
    RawRecords::delete(database, &names::message_name(&account(), 10)).unwrap();
    let counter_before = stored(database, &names::counter_name(account().as_bytes()));
    let total_before = stored(database, names::TOTAL_NAME);
    let rows_before = names(database);

    assert_eq!(chunk(database), Err(HistoryError::HistoryDamaged.into()));

    assert_eq!(names(database), rows_before);
    assert_eq!(
        stored(database, &names::counter_name(account().as_bytes())),
        counter_before
    );
    assert_eq!(stored(database, names::TOTAL_NAME), total_before);
}

#[test]
fn a_counter_in_the_old_17_byte_form_is_malformed_for_the_prune_a_page_and_a_send() {
    let fixture = fixture();
    let database = &fixture.database;
    store_setting(database, Some(setting(100)));
    let old_form = [
        vec![0x01],
        3_u64.to_be_bytes().to_vec(),
        33_u64.to_be_bytes().to_vec(),
    ]
    .concat();
    plant(
        database,
        &names::counter_name(account().as_bytes()),
        &old_form,
    );

    assert_eq!(chunk(database), Err(malformed_error()));
    assert_eq!(
        crate::history::page(database, &account(), None, 5).err(),
        Some(malformed_error())
    );
    assert_eq!(
        database.transaction(|transaction| crate::history::record_sent(
            transaction,
            &HistorySettings::default(),
            &account(),
            1,
            b"new",
            &crate::history::SentRow::to_one_device()
        )),
        Err(malformed_error())
    );
}

#[test]
fn the_setting_record_stays_when_a_conversation_is_deleted() {
    let fixture = fixture();
    let database = &fixture.database;
    send_rows(database, 5);
    store_setting(database, Some(setting(100)));

    database
        .transaction(|transaction| {
            crate::history::delete_conversation(
                transaction,
                &account(),
                &OutboxSettings::default(),
                9,
            )
        })
        .unwrap();

    assert_eq!(names(database), [RETENTION_NAME.to_owned()]);
    assert_eq!(retention(database), Ok(Some(setting(100))));
}
