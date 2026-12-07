// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_core::seen_messages::EXPIRY;
use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::device::DeviceId;

use super::*;
use crate::seen_messages::{OwedAck, insert_in};

const A: AccountBytes = [0x0A; ACCOUNT_ID_LEN];
const B: AccountBytes = [0x0B; ACCOUNT_ID_LEN];
const NOW: u64 = 1_000_000_000;
const LIFETIME: u64 = EXPIRY.as_secs();

fn database() -> (tempfile::TempDir, Database) {
    let (_, key, _) = crate::test_fixture::real_keys("seen sweep unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &key);
    (directory, database)
}

fn id(number: u16) -> MessageId {
    let mut bytes = [0; MESSAGE_ID_LEN];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn add(database: &Database, form: Form, account: &AccountBytes, number: u16, first_seen: u64) {
    let value = match form {
        Form::Shown => record::encode_shown(first_seen).to_vec(),
        Form::Owed => record::encode_owed(&OwedAck::new(
            first_seen,
            [3; 32],
            DeviceId::new(2).expect("device"),
        ))
        .to_vec(),
    };
    assert!(
        database
            .transaction(|transaction| insert_in(transaction, account, &id(number), form, &value))
            .expect("insert")
    );
}

fn has(database: &Database, form: Form, account: &AccountBytes, number: u16) -> bool {
    RawRecords::get(database, &names::entry_name(form, account, &id(number)))
        .expect("read")
        .is_some()
}

fn total(database: &Database) -> Option<Vec<u8>> {
    RawRecords::get(database, names::TOTAL_NAME)
        .expect("read")
        .map(|value| value.to_vec())
}

#[test]
fn an_entry_is_deleted_at_its_first_seen_time_plus_the_lifetime_and_kept_one_second_before() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW - LIFETIME);
    add(&database, Form::Shown, &A, 2, NOW - LIFETIME + 1);
    let report = sweep(&database, NOW).expect("sweep");
    assert_eq!(report.deleted, 1);
    assert!(!has(&database, Form::Shown, &A, 1));
    assert!(has(&database, Form::Shown, &A, 2));
}

#[test]
fn an_owed_entry_expires_like_a_shown_one() {
    let (_directory, database) = database();
    add(&database, Form::Owed, &A, 1, NOW - LIFETIME);
    add(&database, Form::Owed, &A, 2, NOW - LIFETIME + 1);
    sweep(&database, NOW).expect("sweep");
    assert!(!has(&database, Form::Owed, &A, 1));
    assert!(has(&database, Form::Owed, &A, 2));
}

#[test]
fn an_entry_first_seen_in_the_future_is_kept() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW + 5 * LIFETIME);
    add(&database, Form::Shown, &A, 2, u64::MAX);
    let report = sweep(&database, NOW).expect("sweep");
    assert_eq!(report, SweepReport::default());
    assert!(has(&database, Form::Shown, &A, 1));
    assert!(has(&database, Form::Shown, &A, 2));
}

#[test]
fn the_counts_follow_the_deleted_entries_and_a_count_of_zero_is_no_record() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, 0);
    add(&database, Form::Shown, &A, 2, 0);
    add(&database, Form::Shown, &B, 3, NOW);
    sweep(&database, NOW).expect("sweep");
    assert_eq!(
        RawRecords::get(&database, &names::counter_name(&A))
            .expect("read")
            .map(|v| v.to_vec()),
        None
    );
    assert_eq!(
        RawRecords::get(&database, &names::counter_name(&B))
            .expect("read")
            .map(|v| v.to_vec()),
        Some(vec![0x01, 0, 1])
    );
    assert_eq!(total(&database), Some(vec![0x01, 0, 0, 0, 1]));
}

#[test]
fn the_deletes_run_in_chunks_of_at_most_one_hundred() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            for number in 0..250 {
                RawRecords::put(
                    transaction,
                    &names::entry_name(Form::Shown, &A, &id(number)),
                    &record::encode_shown(0),
                )?;
            }
            counters::rebuild_in(transaction)
        })
        .expect("plant");
    let report = sweep(&database, NOW).expect("sweep");
    assert_eq!(
        report,
        SweepReport {
            deleted: 250,
            chunks: 3,
            largest_chunk: 100
        }
    );
    assert_eq!(total(&database), None);
}

#[test]
fn a_chunk_deletes_only_what_is_still_expired_when_it_runs() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, 0);
    let expired = Expired {
        form: Form::Shown,
        account: A,
        id: id(1),
    };
    // The entry was replaced by one first seen now between the listing and the chunk.
    RawRecords::put(
        &database,
        &names::entry_name(Form::Shown, &A, &id(1)),
        &record::encode_shown(NOW),
    )
    .expect("replace");
    let deleted = database
        .transaction(|transaction| delete_chunk_in(transaction, &[expired], NOW))
        .expect("chunk");
    assert_eq!(deleted, 0);
    assert!(has(&database, Form::Shown, &A, 1));
}

#[test]
fn a_chunk_skips_an_entry_that_is_gone() {
    let (_directory, database) = database();
    let gone = Expired {
        form: Form::Owed,
        account: A,
        id: id(1),
    };
    let deleted = database
        .transaction(|transaction| delete_chunk_in(transaction, &[gone], NOW))
        .expect("chunk");
    assert_eq!(deleted, 0);
}

#[test]
fn a_malformed_row_met_by_the_listing_is_deleted_and_the_counts_rebuilt() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW);
    RawRecords::put(
        &database,
        &names::entry_name(Form::Shown, &A, &id(2)),
        &[0x01, 0, 0],
    )
    .expect("plant");
    RawRecords::put(
        &database,
        &names::entry_name(Form::Owed, &B, &id(3)),
        &[0x02; 42],
    )
    .expect("plant");
    sweep(&database, NOW).expect("sweep");
    assert!(!has(&database, Form::Shown, &A, 2));
    assert!(!has(&database, Form::Owed, &B, 3));
    assert!(has(&database, Form::Shown, &A, 1));
    assert_eq!(total(&database), Some(vec![0x01, 0, 0, 0, 1]));
}

#[test]
fn a_sweep_touches_no_record_outside_the_set() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, 0);
    database
        .put("history-like-record", &[1, 2, 3])
        .expect("put");
    sweep(&database, NOW).expect("sweep");
    assert_eq!(
        database
            .get("history-like-record")
            .expect("read")
            .map(|v| v.to_vec()),
        Some(vec![1, 2, 3])
    );
}

#[test]
fn a_sweep_of_an_empty_set_is_a_report_of_zeros() {
    let (_directory, database) = database();
    assert_eq!(
        sweep(&database, NOW).expect("sweep"),
        SweepReport::default()
    );
}

fn count_of(database: &Database, account: &AccountBytes) -> Option<Vec<u8>> {
    RawRecords::get(database, &names::counter_name(account))
        .expect("read")
        .map(|value| value.to_vec())
}

/// Writes the counts of `account` and of the set as `sender` and `total`, whatever the rows hold.
fn set_counts(database: &Database, account: &AccountBytes, sender: usize, total: usize) {
    database
        .transaction(|transaction| {
            counters::write_in(transaction, account, counters::Counts { sender, total })
        })
        .expect("counts");
}

#[test]
fn a_deleted_malformed_row_makes_the_sweep_rebuild_the_counts_it_was_counted_in() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW);
    RawRecords::put(
        &database,
        &names::entry_name(Form::Shown, &A, &id(2)),
        &[0x01, 0, 0],
    )
    .expect("plant");
    set_counts(&database, &A, 2, 2);
    sweep(&database, NOW).expect("sweep");
    assert_eq!(count_of(&database, &A), Some(vec![0x01, 0, 1]));
    assert_eq!(total(&database), Some(vec![0x01, 0, 0, 0, 1]));
}

#[test]
fn a_sweep_that_deletes_and_finds_nothing_wrong_rebuilds_nothing() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW);
    set_counts(&database, &A, 5, 5);
    let report = sweep(&database, NOW).expect("sweep");
    assert_eq!(report.deleted, 0);
    assert_eq!(count_of(&database, &A), Some(vec![0x01, 0, 5]));
    assert_eq!(total(&database), Some(vec![0x01, 0, 0, 0, 5]));
}

#[test]
fn the_counts_of_each_account_follow_its_own_deleted_entries() {
    let (_directory, database) = database();
    for number in [1, 2, 3] {
        add(
            &database,
            Form::Shown,
            &A,
            number,
            if number < 3 { 0 } else { NOW },
        );
    }
    for number in [4, 5] {
        add(
            &database,
            Form::Shown,
            &B,
            number,
            if number == 4 { 0 } else { NOW },
        );
    }
    let report = sweep(&database, NOW).expect("sweep");
    assert_eq!(report.deleted, 3);
    assert_eq!(count_of(&database, &A), Some(vec![0x01, 0, 1]));
    assert_eq!(count_of(&database, &B), Some(vec![0x01, 0, 1]));
    assert_eq!(total(&database), Some(vec![0x01, 0, 0, 0, 2]));
}

#[test]
fn the_listing_of_expired_entries_stops_at_the_total_cap_of_rows() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            for number in 0..u32::try_from(TOTAL_CAP).expect("cap") {
                let mut bytes = [0; MESSAGE_ID_LEN];
                bytes[..4].copy_from_slice(&number.to_be_bytes());
                RawRecords::put(
                    transaction,
                    &names::entry_name(Form::Shown, &A, &MessageId::from_bytes(bytes)),
                    &record::encode_shown(NOW),
                )?;
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    // The owed rows come after the shown ones: the listing has taken its cap of rows by then.
    add(&database, Form::Owed, &B, 1, 0);
    let report = sweep(&database, NOW).expect("sweep");
    assert_eq!(report.deleted, 0);
    assert!(has(&database, Form::Owed, &B, 1));
}
