// SPDX-License-Identifier: AGPL-3.0-only
//! The eviction watermark and the floor through the public API: what a cap gives up and what the
//! expiry sweep deletes raises, what an insert at or below the threshold is told, what the sweep
//! folds, and what no history delete reaches. The records and their readers are the unit tests of
//! the module.

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::seen_messages::PER_SENDER_CAP;
use pigeon_crypto::account::AccountId;
use pigeon_store::database::Database;
use pigeon_store::history;
use pigeon_store::seen_messages::{
    Insert, Marks, floor_row_name, insert_owed_in, insert_shown_in, marks_in, sweep,
    watermark_count_row_name, watermark_row_name,
};

use super::support::{account_a, account_b, id, owed_at, seen, show, show_at};
use crate::shared::Profile;

const NINETY_DAYS_MS: u64 = 90 * 24 * 3_600 * 1_000;

fn cap() -> u16 {
    u16::try_from(PER_SENDER_CAP).unwrap()
}

fn marks(database: &Database, account: &AccountId) -> Marks {
    database
        .transaction(|transaction| marks_in(transaction, account))
        .unwrap()
}

/// Fills `account` to its cap in one transaction with shown entries `0..cap`, entry `number` first
/// seen at `seen_at + number` and carrying the sender time `time_of(number)`.
fn fill_shown(
    database: &Database,
    account: &AccountId,
    seen_at: u64,
    time_of: impl Fn(u64) -> u64,
) {
    database
        .transaction(|transaction| {
            for number in 0..cap() {
                let number_wide = u64::from(number);
                let added = insert_shown_in(
                    transaction,
                    account,
                    &id(number),
                    seen_at + number_wide,
                    time_of(number_wide),
                )?;
                assert_eq!(added, Insert::Added);
            }
            Ok::<_, pigeon_store::error::StoreError>(())
        })
        .unwrap();
}

#[test]
fn a_cap_eviction_raises_the_watermark_to_the_largest_sender_time_it_gave_up_and_never_lowers_it() {
    let profile = Profile::new();
    let database = &profile.database;
    // The oldest entry carries the largest sender time: the entries given up have falling times.
    fill_shown(database, &account_a(), 100, |number| {
        1_000_000 - number * 10
    });
    assert_eq!(marks(database, &account_a()).account(), None);

    assert!(show(database, &account_a(), cap(), 9_999));
    assert_eq!(marks(database, &account_a()).account(), Some(1_000_000));

    assert!(show(database, &account_a(), cap() + 1, 10_000));
    assert_eq!(
        marks(database, &account_a()).account(),
        Some(1_000_000),
        "the second entry given up has a lower sender time"
    );
    assert_eq!(marks(database, &account_b()).account(), None);
}

#[test]
fn an_id_that_the_cap_gave_up_is_refused_at_its_sender_time_and_shown_one_millisecond_above() {
    let profile = Profile::new();
    let database = &profile.database;
    fill_shown(database, &account_a(), 100, |number| 1_000_000 + number);
    show_at(database, &account_a(), cap(), (9_999, 2_000_000));
    let names_before = database.names_with_prefix("seen-message.").unwrap();

    // Entry 0 was given up; its copy carries the sender time of the entry.
    assert_eq!(
        show_at(database, &account_a(), 0, (10_000, 1_000_000)),
        Insert::AtOrBelowWatermark
    );
    assert_eq!(
        database.names_with_prefix("seen-message.").unwrap(),
        names_before,
        "a refused insert writes nothing and counts nothing"
    );
    assert_eq!(seen(database, &account_a(), 0), None);
    assert_eq!(
        show_at(database, &account_a(), 0, (10_000, 1_000_001)),
        Insert::Added
    );
}

#[test]
fn an_id_found_in_the_set_is_present_whatever_the_marks_say() {
    let profile = Profile::new();
    let database = &profile.database;
    fill_shown(database, &account_a(), 100, |number| 1_000_000 + number);
    show_at(database, &account_a(), cap(), (9_999, 2_000_000));

    // Entry 5 is in the set with a sender time below the watermark: a duplicate, not a refusal.
    assert_eq!(
        show_at(database, &account_a(), 5, (20_000, 1_000_005)),
        Insert::Present
    );
}

#[test]
fn a_cap_eviction_of_an_owed_entry_raises_the_watermark_too() {
    let profile = Profile::new();
    let database = &profile.database;
    database
        .transaction(|transaction| {
            for number in 0..cap() {
                let wide = u64::from(number);
                let owed = owed_at(100 + wide, 500_000 + wide);
                assert_eq!(
                    insert_owed_in(transaction, &account_a(), &id(number), &owed)?,
                    Insert::Added
                );
            }
            Ok::<_, pigeon_store::error::StoreError>(())
        })
        .unwrap();

    assert!(show(database, &account_a(), cap(), 9_999));

    assert_eq!(marks(database, &account_a()).account(), Some(500_000));
    assert_eq!(
        seen(database, &account_a(), 0),
        None,
        "entry 0 was the one given up"
    );
}

#[test]
fn the_expiry_raises_the_floor_to_the_largest_sender_time_it_deleted_and_covers_every_account() {
    let profile = Profile::new();
    let database = &profile.database;
    let now = 2_000_000_000;
    show_at(database, &account_a(), 1, (0, 7_000));
    show_at(database, &account_a(), 2, (0, 9_000));
    show_at(database, &account_b(), 3, (now, 99_000));
    assert!(database.get(floor_row_name()).unwrap().is_none());

    let report = sweep(database, now * 1_000).unwrap();

    assert_eq!(report.deleted, 2);
    assert!(
        database.get(floor_row_name()).unwrap().is_some(),
        "the floor is one record under its own name"
    );
    assert_eq!(marks(database, &account_a()).floor(), Some(9_000));
    assert_eq!(marks(database, &account_b()).floor(), Some(9_000));
    assert_eq!(
        show_at(database, &account_b(), 8, (now, 9_000)),
        Insert::AtOrBelowWatermark
    );
    assert_eq!(
        show_at(database, &account_b(), 8, (now, 9_001)),
        Insert::Added
    );
}

#[test]
fn an_entry_that_is_kept_by_the_sweep_does_not_raise_the_floor() {
    let profile = Profile::new();
    let database = &profile.database;
    let now = 2_000_000_000;
    show_at(database, &account_a(), 1, (now, 77_000));

    sweep(database, now * 1_000).unwrap();

    assert_eq!(marks(database, &account_a()).floor(), None);
}

#[test]
fn a_clock_set_back_leaves_the_floor_where_it_was() {
    let profile = Profile::new();
    let database = &profile.database;
    show_at(database, &account_a(), 1, (0, 9_000));
    sweep(database, 2_000_000_000 * 1_000).unwrap();
    show_at(database, &account_a(), 2, (0, 4_000));
    // A second entry with a lower time cannot lower what the first raised.
    sweep(database, 2_000_000_001 * 1_000).unwrap();
    assert_eq!(marks(database, &account_a()).floor(), Some(9_000));
}

/// A profile whose account `account` holds a watermark of `time_ms`: a full set whose oldest entry
/// went. The entries are first seen far in the future, so no sweep of the test expires them.
fn profile_with_a_watermark(account: &AccountId, time_ms: u64) -> Profile {
    let profile = Profile::new();
    fill_shown(&profile.database, account, 4_000_000_000, |number| {
        time_ms + number
    });
    assert!(show(&profile.database, account, cap(), 4_000_000_100));
    assert_eq!(marks(&profile.database, account).account(), Some(time_ms));
    profile
}

#[test]
fn the_sweep_folds_a_watermark_of_the_age_of_an_entry_into_the_floor_and_deletes_it() {
    let profile = profile_with_a_watermark(&account_a(), 4_000_000);
    let database = &profile.database;
    assert!(
        database
            .get(&watermark_row_name(&account_a()))
            .unwrap()
            .is_some()
    );

    let one_before = 4_000_000 + NINETY_DAYS_MS - 1;
    let report = sweep(database, one_before).unwrap();
    assert_eq!(report.marks_deleted, 0);
    assert_eq!(marks(database, &account_a()).account(), Some(4_000_000));
    assert_eq!(marks(database, &account_a()).floor(), None);

    let report = sweep(database, one_before + 1).unwrap();

    assert_eq!(report.marks_deleted, 1);
    assert_eq!(
        (report.deleted, report.chunks, report.largest_chunk),
        (0, 1, 1),
        "the one watermark is one chunk of its own"
    );
    let after = marks(database, &account_a());
    assert_eq!((after.account(), after.floor()), (None, Some(4_000_000)));
    assert!(
        database
            .get(&watermark_row_name(&account_a()))
            .unwrap()
            .is_none()
    );
    assert!(
        database.get(watermark_count_row_name()).unwrap().is_none(),
        "the count of no watermark is no record"
    );
    assert_eq!(
        show_at(database, &account_a(), 0, (4_000_000_500, 4_000_000)),
        Insert::AtOrBelowWatermark,
        "the floor refuses what the watermark refused"
    );
}

#[test]
fn the_sweep_deletes_a_watermark_that_the_floor_covers_and_keeps_one_above_it() {
    // Both watermarks are younger than an entry at `now`, so only the floor can delete one.
    let now_ms = 2_000_000_000_000;
    let profile = profile_with_a_watermark(&account_a(), 1_995_000_000_000);
    let database = &profile.database;
    fill_shown(database, &account_b(), 4_000_000_000, |number| {
        1_999_900_000_000 + number
    });
    assert!(show(database, &account_b(), cap(), 4_000_000_100));
    // An entry that expired by `now` carries the floor above the watermark of A and below B's.
    show_at(database, &account_a(), 9_999, (0, 1_999_000_000_000));

    let report = sweep(database, now_ms).unwrap();

    assert_eq!(report.marks_deleted, 1);
    let a = marks(database, &account_a());
    assert_eq!((a.account(), a.floor()), (None, Some(1_999_000_000_000)));
    assert_eq!(
        marks(database, &account_b()).account(),
        Some(1_999_900_000_000)
    );
}

#[test]
fn no_history_delete_removes_a_watermark_or_the_floor() {
    // Younger than an entry at the sweep, so the sweep leaves it.
    let profile = profile_with_a_watermark(&account_a(), 1_995_000_000_000);
    let database = &profile.database;
    show_at(database, &account_b(), 9_999, (0, 4_500_000));
    sweep(database, 2_000_000_000 * 1_000).unwrap();
    assert!(marks(database, &account_a()).account().is_some());
    assert_eq!(marks(database, &account_a()).floor(), Some(4_500_000));
    let before = database.names_with_prefix("seen-message.").unwrap();
    assert!(before.contains(&watermark_count_row_name().to_owned()));

    database
        .transaction(|transaction| {
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                &account_a(),
                1,
                b"hello",
            )?;
            history::delete_conversation(
                transaction,
                &account_a(),
                &OutboxSettings::default(),
                2_000_000_000,
            )
        })
        .unwrap();

    assert_eq!(database.names_with_prefix("seen-message.").unwrap(), before);
    assert_eq!(marks(database, &account_a()).floor(), Some(4_500_000));
}
