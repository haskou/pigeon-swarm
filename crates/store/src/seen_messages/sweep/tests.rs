// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_core::seen_messages::EXPIRY;
use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::device::DeviceId;

use super::*;
use crate::seen_messages::{Insert, OwedAck, insert_in, tests::times};

const A: AccountBytes = [0x0A; ACCOUNT_ID_LEN];
const B: AccountBytes = [0x0B; ACCOUNT_ID_LEN];
/// The clock of a test that does not look at it, in unix milliseconds.
const NOW_MS: u64 = 1_000_000;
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
        Form::Shown => record::encode_shown(times(first_seen)).to_vec(),
        Form::Owed => record::encode_owed(&OwedAck::new(
            first_seen,
            times(first_seen).sender_time_ms,
            [3; 32],
            DeviceId::new(2).expect("device"),
            vec![1],
        ))
        .expect("owed"),
    };
    assert_eq!(
        database
            .transaction(|transaction| insert_in(
                transaction,
                account,
                &id(number),
                form,
                (&value, times(first_seen).sender_time_ms),
                NOW_MS
            ))
            .expect("insert"),
        Insert::Added
    );
}

/// The sweep at `now` unix seconds.
fn sweep_at(database: &Database, now: u64) -> Result<SweepReport, StoreError> {
    sweep(database, now * 1_000)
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
    let report = sweep_at(&database, NOW).expect("sweep");
    assert_eq!(report.deleted, 1);
    assert!(!has(&database, Form::Shown, &A, 1));
    assert!(has(&database, Form::Shown, &A, 2));
}

#[test]
fn an_owed_entry_expires_like_a_shown_one() {
    let (_directory, database) = database();
    add(&database, Form::Owed, &A, 1, NOW - LIFETIME);
    add(&database, Form::Owed, &A, 2, NOW - LIFETIME + 1);
    sweep_at(&database, NOW).expect("sweep");
    assert!(!has(&database, Form::Owed, &A, 1));
    assert!(has(&database, Form::Owed, &A, 2));
}

#[test]
fn an_entry_first_seen_in_the_future_is_kept() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW + 5 * LIFETIME);
    add(&database, Form::Shown, &A, 2, u64::MAX);
    let report = sweep_at(&database, NOW).expect("sweep");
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
    sweep_at(&database, NOW).expect("sweep");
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
                    &record::encode_shown(times(0)),
                )?;
            }
            counters::rebuild_in(transaction, NOW_MS)
        })
        .expect("plant");
    let report = sweep_at(&database, NOW).expect("sweep");
    assert_eq!(
        report,
        SweepReport {
            deleted: 250,
            marks_deleted: 0,
            chunks: 3,
            largest_chunk: 100,
            stopped: false,
        }
    );
    assert_eq!(total(&database), None);
}

/// 250 expired entries and one old watermark: three chunks, the listing of the watermarks and one
/// chunk of them, each asked for before it runs.
#[test]
fn a_sweep_that_its_caller_ends_stops_before_the_next_chunk_and_the_next_sweep_does_the_rest() {
    let after = [(0, 0), (100, 0), (200, 0), (250, 0), (250, 0), (250, 1)];
    for (allowed, (deleted, marks_deleted)) in after.into_iter().enumerate() {
        let (_directory, database) = database();
        database
            .transaction(|transaction| {
                for number in 0..250 {
                    RawRecords::put(
                        transaction,
                        &names::entry_name(Form::Shown, &A, &id(number)),
                        &record::encode_shown(times(0)),
                    )?;
                }
                watermark::raise_account_in(transaction, &B, 1)?;
                counters::rebuild_in(transaction, NOW_MS)
            })
            .expect("plant");
        let asked = Cell::new(0);

        let report = sweep_while(&database, NOW * 1_000, || {
            asked.set(asked.get() + 1);
            asked.get() <= allowed
        })
        .expect("sweep");

        let stopped = allowed < after.len() - 1;
        assert_eq!(
            (report.deleted, report.marks_deleted, report.stopped),
            (deleted, marks_deleted, stopped),
            "{allowed} allowed"
        );
        assert_eq!(asked.get(), allowed + usize::from(stopped));
        let rest = sweep_at(&database, NOW).expect("sweep");
        assert_eq!(
            (rest.deleted, rest.marks_deleted, rest.stopped),
            (250 - deleted, 1 - marks_deleted, false),
            "{allowed} allowed"
        );
    }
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
        &record::encode_shown(times(NOW)),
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
    sweep_at(&database, NOW).expect("sweep");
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
    sweep_at(&database, NOW).expect("sweep");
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
        sweep_at(&database, NOW).expect("sweep"),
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
    sweep_at(&database, NOW).expect("sweep");
    assert_eq!(count_of(&database, &A), Some(vec![0x01, 0, 1]));
    assert_eq!(total(&database), Some(vec![0x01, 0, 0, 0, 1]));
}

#[test]
fn a_sweep_that_deletes_and_finds_nothing_wrong_rebuilds_nothing() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW);
    set_counts(&database, &A, 5, 5);
    let report = sweep_at(&database, NOW).expect("sweep");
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
    let report = sweep_at(&database, NOW).expect("sweep");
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
                    &record::encode_shown(times(NOW)),
                )?;
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    // The owed rows come after the shown ones: the listing has taken its cap of rows by then.
    add(&database, Form::Owed, &B, 1, 0);
    let report = sweep_at(&database, NOW).expect("sweep");
    assert_eq!(report.deleted, 0);
    assert!(has(&database, Form::Owed, &B, 1));
}

fn marks(database: &Database, account: &AccountBytes) -> watermark::Marks {
    database
        .transaction(|transaction| watermark::marks_in(transaction, account))
        .expect("marks")
}

/// The repaired mark of the sweep at `now` unix seconds.
const fn repaired(now: u64) -> u64 {
    now * 1_000 + 3_600_000
}

#[test]
fn a_damaged_floor_beside_an_expired_entry_is_repaired_and_the_entry_still_expires() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW - LIFETIME);
    add(&database, Form::Shown, &A, 2, NOW);
    RawRecords::put(&database, names::FLOOR_NAME, &[0x01, 1]).expect("plant");

    let report = sweep_at(&database, NOW).expect("one sweep is enough");

    assert_eq!(report.deleted, 1);
    assert!(!has(&database, Form::Shown, &A, 1));
    assert!(has(&database, Form::Shown, &A, 2));
    assert_eq!(marks(&database, &A).floor(), Some(repaired(NOW)));
}

#[test]
fn a_damaged_watermark_is_repaired_by_the_sweep_a_copy_at_it_is_refused_and_one_above_is_shown() {
    let (_directory, database) = database();
    RawRecords::put(&database, &names::watermark_name(&A), &[0x01, 1]).expect("plant");
    let insert = |number: u16, sender_time_ms: u64| {
        let value = record::encode_shown(record::Times {
            first_seen: NOW,
            sender_time_ms,
        });
        database
            .transaction(|transaction| {
                insert_in(
                    transaction,
                    &A,
                    &id(number),
                    Form::Shown,
                    (&value, sender_time_ms),
                    NOW * 1_000,
                )
            })
            .expect("insert")
    };

    sweep_at(&database, NOW).expect("sweep");

    assert_eq!(marks(&database, &A).account(), Some(repaired(NOW)));
    assert_eq!(insert(1, repaired(NOW)), Insert::AtOrBelowWatermark);
    assert_eq!(insert(2, repaired(NOW) + 1), Insert::Added);
    assert_eq!(marks(&database, &B).account(), None, "no other account");
}

#[test]
fn a_malformed_entry_among_live_ones_raises_the_floor_to_the_repaired_mark_in_the_sweep() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW);
    add(&database, Form::Owed, &A, 2, NOW);
    RawRecords::put(
        &database,
        &names::entry_name(Form::Shown, &A, &id(3)),
        &[0x01, 0],
    )
    .expect("plant");

    sweep_at(&database, NOW).expect("sweep");

    assert!(has(&database, Form::Shown, &A, 1), "a live entry stays");
    assert!(has(&database, Form::Owed, &A, 2), "a live entry stays");
    assert!(
        !has(&database, Form::Shown, &A, 3),
        "the malformed one goes"
    );
    assert_eq!(marks(&database, &A).floor(), Some(repaired(NOW)));
}

#[test]
fn an_entry_that_became_malformed_after_the_listing_raises_the_floor_when_its_chunk_deletes_it() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, 0);
    let expired = database
        .transaction(|transaction| list_expired_in(transaction, NOW * 1_000))
        .expect("list");
    RawRecords::put(
        &database,
        &names::entry_name(Form::Shown, &A, &id(1)),
        &[0x01, 9],
    )
    .expect("damage after the listing");

    let deleted = database
        .transaction(|transaction| delete_chunk_in(transaction, &expired, NOW * 1_000))
        .expect("chunk");

    assert_eq!(deleted, 1);
    assert_eq!(marks(&database, &A).floor(), Some(repaired(NOW)));
}

#[test]
fn a_sweep_of_clean_records_raises_the_floor_to_no_repaired_mark() {
    let (_directory, database) = database();
    add(&database, Form::Shown, &A, 1, NOW);

    sweep_at(&database, NOW).expect("sweep");

    assert_eq!(marks(&database, &A).floor(), None);
    assert_eq!(marks(&database, &A).account(), None);
}
