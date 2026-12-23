// SPDX-License-Identifier: AGPL-3.0-only
//! The size bound of the history through the public API of the store, on real rows: a row is
//! charged its value plus the row overhead, the bounds of the conversation and of the profile
//! each accept a row that reaches them and refuse one above them, nothing is deleted at a bound,
//! and a conversation at its bound does not stop another. The planted counters and totals are in
//! the unit tests of the module.

use pigeon_core::history::charge::{Room, Scope};
use pigeon_core::history::settings::{HistorySettings, HistoryValues};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::database::Database;
use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::{history, message_requests};

use super::support::{account_a, account_b, read, texts};
use crate::shared::Profile;

const MIB: u64 = 1024 * 1024;

/// What a sent row to one device is charged beyond its text: 26 header bytes, 1 024 of overhead
/// and the pointer (1 024 of overhead, 43 fixed bytes and one entry of 17).
const BEYOND_TEXT: u64 = 26 + 1_024 + 1_024 + 43 + 17;

fn account_c() -> AccountId {
    *mothers::account_keys_c().unwrap().account_id()
}

fn settings(profile_bytes: u64, conversation_bytes: u64) -> HistorySettings {
    HistorySettings::new(HistoryValues {
        profile_bytes,
        conversation_bytes,
    })
    .unwrap()
}

fn full(scope: Scope) -> Result<u64, StoreError> {
    Err(HistoryError::HistoryFull(scope).into())
}

/// Appends one row that is charged `charge` bytes; the pre-check is asked first and must say
/// what the write then does.
fn append(
    database: &Database,
    settings: &HistorySettings,
    account: &AccountId,
    charge: u64,
) -> Result<u64, StoreError> {
    let text = "x".repeat(usize::try_from(charge - BEYOND_TEXT).unwrap());
    let asked =
        message_requests::room(database, settings, account.as_bytes(), Some(text.len())).unwrap();
    let written = database.transaction(|transaction| {
        history::record_sent(
            transaction,
            settings,
            account,
            1,
            text.as_bytes(),
            &pigeon_store::history::SentRow::to_one_device(),
        )
    });
    match (&written, asked) {
        (Ok(_), Room::Fits) => {}
        (Err(StoreError::History(HistoryError::HistoryFull(scope))), Room::Full(asked)) => {
            assert_eq!(
                *scope, asked,
                "the pre-check names the scope the write refuses"
            );
        }
        (outcome, verdict) => panic!("the pre-check said {verdict:?}, the write {outcome:?}"),
    }
    written
}

/// Appends rows to `account` until it is charged exactly `target` bytes: rows of the largest
/// text, then the one row that is left.
fn fill_to(database: &Database, settings: &HistorySettings, account: &AccountId, target: u64) {
    let largest = u64::try_from(MAX_TEXT_BYTES).unwrap() + BEYOND_TEXT;
    let mut left = target - charged(database, account).0;
    while left > 0 {
        let take = if left > largest + 2_135 {
            largest
        } else if left > largest {
            left - 2_135
        } else {
            left
        };
        append(database, settings, account, take).unwrap();
        left -= take;
    }
}

/// The charged bytes of the conversation with `account` and of the profile.
fn charged(database: &Database, account: &AccountId) -> (u64, u64) {
    let usage = history::usage(database, account).unwrap();
    (usage.conversation.charged(), usage.profile.charged())
}

#[test]
fn a_one_byte_text_is_charged_2135_bytes_and_the_longest_text_260125() {
    let profile = Profile::new();
    let database = &profile.database;
    let defaults = HistorySettings::default();

    append(database, &defaults, &account_a(), 2_135).unwrap();
    assert_eq!(charged(database, &account_a()), (2_135, 2_135));
    let text = "x".repeat(MAX_TEXT_BYTES);
    database
        .transaction(|transaction| {
            history::record_sent(
                transaction,
                &defaults,
                &account_b(),
                1,
                text.as_bytes(),
                &pigeon_store::history::SentRow::to_one_device(),
            )
        })
        .unwrap();

    assert_eq!(charged(database, &account_b()), (260_125, 2_135 + 260_125));
}

#[test]
fn a_row_that_brings_a_conversation_to_its_bound_minus_one_or_to_it_is_stored_and_one_above_is_refused()
 {
    let bounds = settings(4 * MIB, MIB);
    for (offset, stored) in [(-1_i64, true), (0, true), (1, false)] {
        let profile = Profile::new();
        let database = &profile.database;
        let before = (MIB - 5_000).checked_add_signed(offset).unwrap();
        fill_to(database, &bounds, &account_a(), before);

        let outcome = append(database, &bounds, &account_a(), 5_000);

        if stored {
            assert!(outcome.is_ok(), "offset {offset}");
        } else {
            assert_eq!(outcome, full(Scope::Conversation), "offset {offset}");
        }
        let held = before + if stored { 5_000 } else { 0 };
        assert_eq!(charged(database, &account_a()), (held, held));
    }
}

#[test]
fn a_row_that_brings_the_profile_to_its_bound_minus_one_or_to_it_is_stored_and_one_above_is_refused()
 {
    let bounds = settings(4 * MIB, 2 * MIB);
    for (offset, stored) in [(-1_i64, true), (0, true), (1, false)] {
        let profile = Profile::new();
        let database = &profile.database;
        fill_to(database, &bounds, &account_a(), MIB + MIB / 2);
        fill_to(database, &bounds, &account_b(), MIB + MIB / 2);
        let third = (MIB - 5_000).checked_add_signed(offset).unwrap();
        fill_to(database, &bounds, &account_c(), third);

        let outcome = append(database, &bounds, &account_c(), 5_000);

        if stored {
            assert!(outcome.is_ok(), "offset {offset}");
        } else {
            assert_eq!(outcome, full(Scope::Profile), "offset {offset}");
        }
        let held = third + if stored { 5_000 } else { 0 };
        assert_eq!(charged(database, &account_c()).0, held);
        assert_eq!(charged(database, &account_c()).1, 3 * MIB + held);
    }
}

#[test]
fn a_conversation_at_its_bound_does_not_stop_a_row_in_another_conversation() {
    let profile = Profile::new();
    let database = &profile.database;
    let bounds = settings(4 * MIB, MIB);
    fill_to(database, &bounds, &account_a(), MIB);

    assert_eq!(
        append(database, &bounds, &account_a(), 2_135),
        full(Scope::Conversation)
    );
    append(database, &bounds, &account_b(), 2_135).unwrap();

    assert_eq!(charged(database, &account_b()).0, 2_135);
}

#[test]
fn two_conversations_at_their_bound_fill_the_profile_and_a_delete_makes_room() {
    let profile = Profile::new();
    let database = &profile.database;
    let bounds = settings(4 * MIB, 2 * MIB);
    fill_to(database, &bounds, &account_a(), 2 * MIB);
    fill_to(database, &bounds, &account_b(), 2 * MIB);

    for account in [account_a(), account_b()] {
        assert_eq!(
            append(database, &bounds, &account, 2_135),
            full(Scope::Conversation)
        );
    }
    assert_eq!(
        append(database, &bounds, &account_c(), 2_135),
        full(Scope::Profile),
        "a third conversation is refused too"
    );
    assert!(
        !read(database, &account_a(), None, 50)
            .unwrap()
            .messages()
            .is_empty()
    );

    database
        .transaction(|transaction| {
            history::delete_conversation(
                transaction,
                &account_a(),
                &pigeon_core::outbox::settings::OutboxSettings::default(),
                1,
            )
        })
        .unwrap();

    append(database, &bounds, &account_c(), 2_135).unwrap();
    assert_eq!(charged(database, &account_c()), (2_135, 2 * MIB + 2_135));
}

#[test]
fn a_lowered_bound_refuses_new_rows_and_deletes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    fill_to(database, &settings(4 * MIB, 2 * MIB), &account_a(), 2 * MIB);
    let rows = history::usage(database, &account_a())
        .unwrap()
        .conversation
        .rows();
    let first_page = texts(&read(database, &account_a(), None, 50).unwrap());

    let lowered = settings(4 * MIB, MIB);
    assert_eq!(
        append(database, &lowered, &account_a(), 2_135),
        full(Scope::Conversation)
    );

    let usage = history::usage(database, &account_a()).unwrap();
    assert_eq!(
        (usage.conversation.rows(), usage.conversation.charged()),
        (rows, 2 * MIB)
    );
    assert_eq!(
        texts(&read(database, &account_a(), None, 50).unwrap()),
        first_page
    );
}
