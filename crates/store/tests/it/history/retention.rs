// SPDX-License-Identifier: AGPL-3.0-only
//! The optional retention of the history through the public API of the store, on a real
//! `SQLCipher` profile: off by default, the newest rows stay, a chunk is at most 100 rows and
//! asks again, an open copy of the account stops it, a page and a delete work from the lowest
//! live row, no index is used twice, and no seen id or watermark is touched. The planted records
//! (a malformed setting, a damaged range, a counter in the old form) are in the unit tests of the
//! module.

use pigeon_core::history::retention::{RetentionSetting, SkipReason};
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::database::Database;
use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::history::{self, Cursor, PruneStep};
use pigeon_store::outbox::{
    PendingCopy, PruneRun, QueuedCopy, Route, SealedBlob, enqueue_in, finish_in, keep_pending_in,
};
use pigeon_store::seen_messages::{Insert, insert_shown_in, sweep};

use super::support::{account_a, account_b, delete_conversation, read, texts};
use crate::shared::Profile;

/// The provisioning seed of test account A.
const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const NOW: u64 = 1_800_000_000;

fn setting(rows: u32) -> RetentionSetting {
    RetentionSetting::new(rows).unwrap()
}

fn set(database: &Database, rows: Option<u32>) {
    database
        .transaction(|transaction| history::set_retention(transaction, rows.map(setting)))
        .unwrap();
}

/// Sends `count` texts `m0`, `m1`, ... to `account` in one transaction.
fn send(database: &Database, account: &AccountId, count: u64) {
    database
        .transaction(|transaction| {
            for number in 0..count {
                history::record_sent(
                    transaction,
                    &HistorySettings::default(),
                    account,
                    number,
                    format!("m{number}").as_bytes(),
                    &pigeon_store::history::SentRow::to_one_device(),
                )?;
            }
            Ok::<(), StoreError>(())
        })
        .unwrap();
}

/// One chunk of the prune of `account`, in a transaction of its own.
fn chunk(database: &Database, account: &AccountId) -> PruneStep {
    database
        .transaction(|transaction| {
            history::prune_chunk_in(
                transaction,
                account,
                &mut PruneRun::new(OutboxSettings::default(), NOW),
            )
        })
        .unwrap()
}

/// Chunks of `account` until one deletes nothing: every step taken, the last one included.
fn prune(database: &Database, account: &AccountId) -> Vec<PruneStep> {
    let most = rows_in(database, account);
    let mut steps = Vec::new();
    loop {
        assert!(steps.len() as u64 <= most, "a chunk deleted nothing");
        let step = chunk(database, account);
        steps.push(step);
        if !matches!(step, PruneStep::Pruned { .. }) {
            return steps;
        }
    }
}

fn rows_in(database: &Database, account: &AccountId) -> u64 {
    history::usage(database, account)
        .unwrap()
        .conversation
        .rows()
}

fn newest_first(first: u64, last: u64) -> Vec<String> {
    (first..=last)
        .rev()
        .map(|number| format!("m{number}"))
        .collect()
}

fn id(byte: u8) -> MessageId {
    MessageId::from_bytes([byte; 16])
}

/// A device of [`peer`] with a key of its own: one value per test, because every call makes a
/// new key.
fn address() -> SessionRecordAddress {
    let device = crate::shared::remote_device(SEED, 1, mothers::device_auth_public_key());
    SessionRecordAddress::of(&device).unwrap()
}

/// The account whose conversation the outbox rows of [`address`] belong to: test account A.
fn peer() -> AccountId {
    account_a()
}

fn message_copy(byte: u8, history_index: u64) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

fn queue(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &message_copy(byte, history_index),
                Admission::Message,
            )
        })
        .unwrap();
}

fn finish(database: &Database, address: &SessionRecordAddress, byte: u8, trigger: Trigger) {
    database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &id(byte),
                trigger,
                NOW + 1,
            )
        })
        .unwrap();
}

/// A copy of the text at `history_index` that a node took and nobody acknowledged yet.
fn await_acknowledgement(
    database: &Database,
    address: &SessionRecordAddress,
    byte: u8,
    history_index: u64,
) {
    queue(database, address, byte, history_index);
    finish(database, address, byte, Trigger::NodeAccepted);
}

fn keep_pending(database: &Database, address: &SessionRecordAddress, byte: u8, history_index: u64) {
    let text = PendingCopy::new(id(byte), NOW, history_index, vec![1]).unwrap();
    database
        .transaction(|transaction| {
            keep_pending_in(
                transaction,
                &OutboxSettings::default(),
                &[(address.clone(), text)],
            )
        })
        .unwrap();
}

#[test]
fn retention_is_off_by_default_and_a_prune_deletes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 300);

    assert_eq!(history::retention(database), Ok(None));
    assert_eq!(chunk(database, &account_a()), PruneStep::Off);

    assert_eq!(rows_in(database, &account_a()), 300);
    assert_eq!(
        database
            .names_with_prefix("history.v1.retention")
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn the_record_is_five_bytes_and_survives_a_reopen_and_off_removes_it() {
    let mut profile = Profile::new();
    set(&profile.database, Some(2_500));
    assert_eq!(
        profile
            .database
            .get("history.v1.retention")
            .unwrap()
            .map(|value| value.to_vec()),
        Some(vec![1, 0, 0, 9, 0xC4])
    );

    profile.restart();

    assert_eq!(
        history::retention(&profile.database),
        Ok(Some(setting(2_500)))
    );
    set(&profile.database, None);
    assert_eq!(history::retention(&profile.database), Ok(None));
    assert_eq!(profile.database.get("history.v1.retention").unwrap(), None);
}

#[test]
fn the_generic_writers_refuse_the_setting_name() {
    let profile = Profile::new();
    assert_eq!(
        profile
            .database
            .put("history.v1.retention", &[1, 0, 0, 0, 100]),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        profile.database.delete("history.v1.retention"),
        Err(StoreError::ReservedRecordName)
    );
}

#[test]
fn the_newest_rows_stay_in_chunks_of_at_most_100_and_the_prune_ends_in_a_skip() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 301);
    set(database, Some(100));

    let steps = prune(database, &account_a());

    assert_eq!(
        steps,
        [
            PruneStep::Pruned { rows: 100 },
            PruneStep::Pruned { rows: 100 },
            PruneStep::Pruned { rows: 1 },
            PruneStep::Skipped(SkipReason::WithinSetting),
        ]
    );
    let page = read(database, &account_a(), None, 100).unwrap();
    assert_eq!(texts(&page), newest_first(201, 300));
    assert_eq!(page.next(), None);
}

#[test]
fn a_conversation_at_the_setting_or_below_it_keeps_every_row() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 100);
    send(database, &account_b(), 40);
    set(database, Some(100));

    assert_eq!(
        prune(database, &account_a()),
        [PruneStep::Skipped(SkipReason::WithinSetting)]
    );
    assert_eq!(
        prune(database, &account_b()),
        [PruneStep::Skipped(SkipReason::WithinSetting)]
    );
    assert_eq!(rows_in(database, &account_a()), 100);
    assert_eq!(rows_in(database, &account_b()), 40);
}

#[test]
fn one_row_above_the_setting_deletes_exactly_one_row() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 101);
    set(database, Some(100));

    assert_eq!(chunk(database, &account_a()), PruneStep::Pruned { rows: 1 });

    let page = read(database, &account_a(), None, 100).unwrap();
    assert_eq!(texts(&page), newest_first(1, 100));
}

#[test]
fn only_the_conversation_that_is_pruned_loses_rows() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 250);
    send(database, &account_b(), 250);
    set(database, Some(100));

    prune(database, &account_a());

    assert_eq!(rows_in(database, &account_a()), 100);
    assert_eq!(rows_in(database, &account_b()), 250);
    let usage = history::usage(database, &account_b()).unwrap();
    assert_eq!(usage.profile.rows(), 350, "the total follows the prune");
    prune(database, &account_b());
    let usage = history::usage(database, &account_b()).unwrap();
    assert_eq!(
        (usage.conversation.rows(), usage.profile.rows()),
        (100, 200)
    );
    assert_eq!(
        usage.profile.value_bytes(),
        history::usage(database, &account_a())
            .unwrap()
            .conversation
            .value_bytes()
            + usage.conversation.value_bytes()
    );
}

#[test]
fn a_page_after_a_prune_starts_at_the_newest_and_stops_at_the_lowest_live_row() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 250);
    set(database, Some(100));
    prune(database, &account_a());

    let mut cursor = None;
    let mut seen = Vec::new();
    for size in [30, 30, 30, 10] {
        let page = read(database, &account_a(), cursor, size).unwrap();
        assert_eq!(page.messages().len(), size);
        seen.extend(texts(&page));
        cursor = page.next();
    }

    assert_eq!(cursor, None, "the last page reaches the lowest live row");
    assert_eq!(seen, newest_first(150, 249));
}

#[test]
fn a_cursor_at_or_below_the_lowest_live_row_is_an_empty_page_and_one_above_the_end_is_refused() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 250);
    set(database, Some(100));
    prune(database, &account_a());

    for cursor in [0, 100, 149, 150] {
        let page = read(database, &account_a(), Some(Cursor::new(cursor)), 50).unwrap();
        assert!(page.messages().is_empty(), "cursor {cursor}");
        assert_eq!(page.next(), None, "cursor {cursor}");
    }
    let one_above = read(database, &account_a(), Some(Cursor::new(151)), 50).unwrap();
    assert_eq!(texts(&one_above), ["m150"]);
    assert_eq!(
        texts(&read(database, &account_a(), Some(Cursor::new(250)), 3).unwrap()),
        ["m249", "m248", "m247"]
    );
    assert_eq!(
        read(database, &account_a(), Some(Cursor::new(251)), 3).err(),
        Some(HistoryError::CursorOutOfRange.into())
    );
}

#[test]
fn no_index_is_used_again_after_a_prune() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 250);
    set(database, Some(100));
    prune(database, &account_a());

    let index = database
        .transaction(|transaction| {
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                &account_a(),
                9,
                b"after",
                &pigeon_store::history::SentRow::to_one_device(),
            )
        })
        .unwrap();

    assert_eq!(
        index, 250,
        "the next index is where it was before the prune"
    );
    assert!(
        history::sent_message(database, &account_a(), 5)
            .unwrap()
            .is_none(),
        "a pruned index reads as no row"
    );
    assert_eq!(
        history::sent_message(database, &account_a(), 250)
            .unwrap()
            .unwrap()
            .text(),
        b"after"
    );
    let page = read(database, &account_a(), None, 2).unwrap();
    assert_eq!(texts(&page), ["after", "m249"]);
    assert_eq!(rows_in(database, &account_a()), 101);
}

#[test]
fn a_delete_after_a_prune_removes_every_row_the_counter_and_the_total_and_restarts_at_zero() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 250);
    set(database, Some(100));
    prune(database, &account_a());

    database
        .transaction(|transaction| delete_conversation(transaction, &account_a()))
        .unwrap();

    assert_eq!(
        database.names_with_prefix("history.").unwrap(),
        ["history.v1.retention"],
        "only the setting is left"
    );
    send(database, &account_a(), 1);
    assert_eq!(
        texts(&read(database, &account_a(), None, 5).unwrap()),
        ["m0"]
    );
    assert_eq!(history::retention(database), Ok(Some(setting(100))));
}

#[test]
fn the_counter_is_in_the_81_byte_form_and_the_total_in_the_17_byte_form_after_a_prune() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 150);
    set(database, Some(100));
    prune(database, &account_a());
    let hex = pigeon_crypto::hex::encode(account_a().as_bytes());
    let value_of = |name: &str| database.get(name).unwrap().unwrap().to_vec();

    let counter = value_of(&format!("history.v1.n.{hex}"));
    let total = value_of("history.v1.total");

    assert_eq!(counter.len(), 81);
    assert_eq!(counter[0], 0x03);
    assert_eq!(counter[1..9], 50_u64.to_be_bytes(), "low");
    assert_eq!(counter[9..17], 150_u64.to_be_bytes(), "next");
    assert_eq!(
        counter[25..33],
        149_u64.to_be_bytes(),
        "the time of the newest row, which the prune does not move"
    );
    assert_eq!(counter[33..41], 50_u64.to_be_bytes(), "nothing read: low");
    assert_eq!(counter[41..49], 0_u64.to_be_bytes(), "own messages only");
    assert_eq!(counter[49..], *account_a().as_bytes(), "the account");
    assert_eq!(total.len(), 17);
    assert_eq!(total[0], 0x01);
    assert_eq!(total[1..9], 100_u64.to_be_bytes(), "the rows kept");
    assert_eq!(
        total[9..],
        counter[17..25],
        "one conversation: the same bytes"
    );
}

#[test]
fn a_queued_copy_of_the_account_keeps_every_row() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &peer(), 250);
    set(database, Some(100));
    queue(database, &address, 1, 249);

    assert_eq!(
        prune(database, &peer()),
        [PruneStep::Skipped(SkipReason::UnfinishedCopy)]
    );

    assert_eq!(rows_in(database, &peer()), 250);
}

#[test]
fn a_pending_text_of_the_account_keeps_every_row_under_an_active_rule() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &peer(), 250);
    set(database, Some(100));
    keep_pending(database, &address, 1, 249);

    assert_eq!(
        prune(database, &peer()),
        [PruneStep::Skipped(SkipReason::UnfinishedCopy)]
    );

    assert_eq!(rows_in(database, &peer()), 250);
    let page = read(database, &peer(), None, 100).unwrap();
    assert_eq!(texts(&page), newest_first(150, 249));
    assert_eq!(
        history::sent_message(database, &peer(), 0)
            .unwrap()
            .unwrap()
            .text(),
        b"m0"
    );
}

#[test]
fn a_copy_of_another_account_does_not_stop_the_prune() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &account_b(), 150);
    send(database, &peer(), 150);
    set(database, Some(100));
    keep_pending(database, &address, 1, 149);

    assert_eq!(
        prune(database, &account_b()),
        [
            PruneStep::Pruned { rows: 50 },
            PruneStep::Skipped(SkipReason::WithinSetting)
        ]
    );
    assert_eq!(
        prune(database, &peer()),
        [PruneStep::Skipped(SkipReason::UnfinishedCopy)]
    );
}

#[test]
fn a_copy_that_was_acknowledged_no_longer_stops_the_prune() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &peer(), 150);
    set(database, Some(100));
    await_acknowledgement(database, &address, 1, 10);
    assert_eq!(
        chunk(database, &peer()),
        PruneStep::Pruned { rows: 10 },
        "stopped at the awaiting copy"
    );

    finish(database, &address, 1, Trigger::Acknowledged);

    assert_eq!(chunk(database, &peer()), PruneStep::Pruned { rows: 40 });
    assert_eq!(rows_in(database, &peer()), 100);
}

#[test]
fn a_chunk_stops_at_the_lowest_row_an_awaiting_copy_reads_back_and_keeps_it_readable() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &peer(), 250);
    set(database, Some(100));
    await_acknowledgement(database, &address, 1, 120);
    await_acknowledgement(database, &address, 2, 140);

    let steps = prune(database, &peer());

    assert_eq!(
        steps,
        [
            PruneStep::Pruned { rows: 100 },
            PruneStep::Pruned { rows: 20 },
            PruneStep::Skipped(SkipReason::AtFloor),
        ]
    );
    assert_eq!(rows_in(database, &peer()), 130);
    for index in [120, 140] {
        assert!(
            history::sent_message(database, &peer(), index)
                .unwrap()
                .is_some(),
            "row {index} can still be sealed again"
        );
    }
    assert!(
        history::sent_message(database, &peer(), 119)
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_awaiting_copy_below_the_newest_rows_does_not_hold_back_what_the_setting_keeps() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &peer(), 250);
    set(database, Some(100));
    await_acknowledgement(database, &address, 1, 240);

    assert_eq!(
        prune(database, &peer()),
        [
            PruneStep::Pruned { rows: 100 },
            PruneStep::Pruned { rows: 50 },
            PruneStep::Skipped(SkipReason::WithinSetting),
        ]
    );
}

#[test]
fn a_send_between_two_chunks_makes_the_next_chunk_skip_and_keeps_the_rest() {
    let profile = Profile::new();
    let database = &profile.database;
    let address = address();
    send(database, &peer(), 350);
    set(database, Some(100));
    assert_eq!(chunk(database, &peer()), PruneStep::Pruned { rows: 100 });

    queue(database, &address, 1, 349);

    assert_eq!(
        chunk(database, &peer()),
        PruneStep::Skipped(SkipReason::UnfinishedCopy)
    );
    assert_eq!(rows_in(database, &peer()), 250);
}

#[test]
fn a_setting_turned_off_between_two_chunks_stops_the_prune() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 350);
    set(database, Some(100));
    assert_eq!(
        chunk(database, &account_a()),
        PruneStep::Pruned { rows: 100 }
    );

    set(database, None);

    assert_eq!(chunk(database, &account_a()), PruneStep::Off);
    assert_eq!(rows_in(database, &account_a()), 250);
}

#[test]
fn a_lower_setting_prunes_what_the_higher_one_kept() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 500);
    set(database, Some(300));
    prune(database, &account_a());
    assert_eq!(rows_in(database, &account_a()), 300);

    set(database, Some(100));
    prune(database, &account_a());

    assert_eq!(rows_in(database, &account_a()), 100);
    assert_eq!(
        texts(&read(database, &account_a(), None, 2).unwrap()),
        ["m499", "m498"]
    );
}

#[test]
fn a_prune_removes_no_seen_id_and_no_watermark() {
    let profile = Profile::new();
    let database = &profile.database;
    send(database, &account_a(), 250);
    database
        .transaction(|transaction| {
            for number in 0..3_u8 {
                let added = insert_shown_in(
                    transaction,
                    &account_a(),
                    &MessageId::from_bytes([number; 16]),
                    1_999_000_000,
                    1_999_000_000_000,
                )?;
                assert_eq!(added, Insert::Added);
            }
            insert_shown_in(
                transaction,
                &account_b(),
                &MessageId::from_bytes([9; 16]),
                0,
                4_500_000,
            )
        })
        .unwrap();
    sweep(database, 2_000_000_000 * 1_000).unwrap();
    let snapshot = || -> Vec<(String, Vec<u8>)> {
        database
            .names_with_prefix("seen-message.")
            .unwrap()
            .into_iter()
            .map(|name| {
                let value = database.get(&name).unwrap().unwrap().to_vec();
                (name, value)
            })
            .collect()
    };
    let before = snapshot();
    assert!(before.len() > 3, "ids, a floor and its counts are held");
    set(database, Some(100));

    prune(database, &account_a());

    assert_eq!(rows_in(database, &account_a()), 100);
    assert_eq!(snapshot(), before);
}
