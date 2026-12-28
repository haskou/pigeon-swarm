// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery of a sent message read by the lasting id of its row, on a real `SQLCipher`
//! profile that is reopened between the write and the read: every state of a copy, several
//! devices, a copy whose finished record was pruned, and the ids that must answer for nothing
//! (a deleted row, a pruned row, a received row, a pointer that outlived its row).

use pigeon_core::history::retention::RetentionSetting;
use pigeon_core::history::row_id::RowId;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::state::{CopyKind, DeliveryState, DropReason, Round};
use pigeon_crypto::account::AccountId;
use pigeon_store::database::Database;
use pigeon_store::error::{HistoryError, StoreError};
use pigeon_store::history::{
    self, CopyOfRow, RowCopy, RowDelivery, SentRow, add_sent_copy_in, states_of_rows,
};
use pigeon_store::outbox::{PruneRun, drop_address_in};

use super::support::{account_a, delete_conversation};
use crate::outbox::support::{
    NOW, SEED_A, address, awaiting_first, enqueue, keep, key, message_copy, pending_copy, settings,
};
use crate::shared::Profile;

pub(super) fn copy_id(low: u8) -> MessageId {
    MessageId::from_bytes([low; 16])
}

/// A sent row of `account` at `time` for a send that reaches `devices` devices, with the first
/// copy of `device` under `copy`; returns its index and its id.
pub(super) fn sent(
    database: &Database,
    account: &AccountId,
    time: u64,
    devices: u8,
    first: (u8, MessageId),
) -> (u64, RowId) {
    let id = RowId::fresh();
    let row = SentRow {
        id,
        devices,
        copies: vec![first],
    };
    let index = database
        .transaction(|transaction| {
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                account,
                time,
                b"text",
                &row,
            )
        })
        .unwrap();
    (index, id)
}

fn later_copy(
    database: &Database,
    account: &AccountId,
    place: (u64, &RowId),
    device: u8,
    copy: MessageId,
) {
    database
        .transaction(|transaction| {
            add_sent_copy_in(transaction, account, place.0, place.1, device, copy)
        })
        .unwrap();
}

fn answer(database: &Database, id: &RowId) -> RowDelivery {
    states_of_rows(database, &[*id]).unwrap().remove(0).unwrap()
}

fn only(device: u8, copy: CopyOfRow) -> RowDelivery {
    RowDelivery::Copies {
        devices: 1,
        copies: vec![RowCopy { device, copy }],
    }
}

#[test]
fn each_state_of_a_copy_is_read_by_the_id_of_its_row_after_a_reopen() {
    let mut profile = Profile::new();
    let account = account_a();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    let other = address(SEED_A, 2, key());
    let third = address(SEED_A, 3, key());

    let (queued_at, queued) = sent(&profile.database, &account, 1, 1, (1, copy_id(1)));
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(copy_id(1), NOW, queued_at),
    )
    .unwrap();
    let (waiting_at, awaiting) = sent(&profile.database, &account, 2, 1, (2, copy_id(2)));
    awaiting_first(
        &profile.database,
        &all,
        &other,
        copy_id(2),
        NOW + 1,
        waiting_at,
    );
    let (kept_at, kept) = sent(&profile.database, &account, 3, 1, (3, copy_id(3)));
    keep(
        &profile.database,
        &all,
        &third,
        pending_copy(copy_id(3), NOW, kept_at),
    )
    .unwrap();
    let (dropped_at, dropped) = sent(&profile.database, &account, 4, 1, (1, copy_id(4)));
    let fourth = address(SEED_A, 1, key());
    enqueue(
        &profile.database,
        &all,
        &fourth,
        &message_copy(copy_id(4), NOW, dropped_at),
    )
    .unwrap();
    profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &all,
                &fourth,
                DropReason::DeviceNotActive,
                NOW + 2,
            )
        })
        .unwrap();
    profile.restart();

    assert_eq!(
        answer(&profile.database, &queued),
        only(
            1,
            CopyOfRow::State(DeliveryState::Queued(CopyKind::Message(Round::First)))
        )
    );
    assert_eq!(
        answer(&profile.database, &awaiting),
        only(
            2,
            CopyOfRow::State(DeliveryState::AwaitingAck(Round::First))
        )
    );
    assert_eq!(
        answer(&profile.database, &kept),
        only(3, CopyOfRow::State(DeliveryState::Pending))
    );
    assert_eq!(
        answer(&profile.database, &dropped),
        only(
            1,
            CopyOfRow::State(DeliveryState::Dropped(DropReason::DeviceNotActive))
        )
    );
}

#[test]
fn a_send_to_two_devices_lists_each_device_with_its_own_state_after_a_reopen() {
    let mut profile = Profile::new();
    let account = account_a();
    let all = settings(|_| {});
    let (first, second) = (address(SEED_A, 1, key()), address(SEED_A, 2, key()));
    let (index, id) = sent(&profile.database, &account, 1, 2, (1, copy_id(1)));
    later_copy(&profile.database, &account, (index, &id), 2, copy_id(2));
    awaiting_first(&profile.database, &all, &first, copy_id(1), NOW + 1, index);
    enqueue(
        &profile.database,
        &all,
        &second,
        &message_copy(copy_id(2), NOW, index),
    )
    .unwrap();
    profile.restart();

    assert_eq!(
        answer(&profile.database, &id),
        RowDelivery::Copies {
            devices: 2,
            copies: vec![
                RowCopy {
                    device: 1,
                    copy: CopyOfRow::State(DeliveryState::AwaitingAck(Round::First)),
                },
                RowCopy {
                    device: 2,
                    copy: CopyOfRow::State(DeliveryState::Queued(CopyKind::Message(Round::First))),
                },
            ],
        }
    );
}

#[test]
fn a_copy_whose_record_was_pruned_is_gone_and_never_waiting() {
    let mut profile = Profile::new();
    let account = account_a();
    let (index, id) = sent(&profile.database, &account, 1, 2, (1, copy_id(1)));
    later_copy(&profile.database, &account, (index, &id), 2, copy_id(2));
    // Neither copy has a record: both ended and their finished records were pruned.
    profile.restart();

    assert_eq!(
        answer(&profile.database, &id),
        RowDelivery::Copies {
            devices: 2,
            copies: vec![
                RowCopy {
                    device: 1,
                    copy: CopyOfRow::Gone,
                },
                RowCopy {
                    device: 2,
                    copy: CopyOfRow::Gone,
                },
            ],
        }
    );
}

/// A send to two devices of which one could not be sealed lists one copy, and the answer after a
/// reopen still says that the send reaches two devices, so the message is not read as delivered
/// to everyone.
#[test]
fn a_device_that_could_not_be_sealed_is_a_device_reached_with_no_copy_after_a_reopen() {
    let mut profile = Profile::new();
    let account = account_a();
    let (_, id) = sent(&profile.database, &account, 1, 2, (1, copy_id(1)));
    profile.restart();

    assert_eq!(
        answer(&profile.database, &id),
        RowDelivery::Copies {
            devices: 2,
            copies: vec![RowCopy {
                device: 1,
                copy: CopyOfRow::Gone,
            }],
        }
    );
}

#[test]
fn an_id_that_never_was_is_unknown() {
    let profile = Profile::new();

    assert_eq!(
        answer(&profile.database, &RowId::fresh()),
        RowDelivery::Unknown
    );
}

#[test]
fn a_deleted_row_is_unknown_and_the_new_row_at_its_index_answers_for_itself() {
    let mut profile = Profile::new();
    let account = account_a();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    let (index, old) = sent(&profile.database, &account, 1, 1, (1, copy_id(1)));
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(copy_id(1), NOW, index),
    )
    .unwrap();
    profile
        .database
        .transaction(|transaction| delete_conversation(transaction, &account))
        .unwrap();
    let (again, new) = sent(&profile.database, &account, 2, 1, (1, copy_id(2)));
    assert_eq!(again, index, "the new message took the index of the old");
    profile.restart();

    assert_eq!(answer(&profile.database, &old), RowDelivery::Unknown);
    assert_eq!(
        answer(&profile.database, &new),
        only(1, CopyOfRow::Gone),
        "the new row has a copy listed and no record, which is its own state"
    );
}

#[test]
fn a_row_pruned_by_the_retention_is_unknown_and_so_are_its_copies() {
    let profile = Profile::new();
    let account = account_a();
    let (_, old) = sent(&profile.database, &account, 1, 1, (1, copy_id(1)));
    let kept: Vec<RowId> = (2..=101)
        .map(|time| sent(&profile.database, &account, time, 1, (1, copy_id(2))).1)
        .collect();
    profile
        .database
        .transaction(|transaction| {
            history::set_retention(transaction, Some(RetentionSetting::new(100).unwrap()))
        })
        .unwrap();
    profile
        .database
        .transaction(|transaction| {
            history::prune_chunk_in(
                transaction,
                &account,
                &mut PruneRun::new(settings(|_| {}), NOW),
            )
        })
        .unwrap();

    assert_eq!(answer(&profile.database, &old), RowDelivery::Unknown);
    assert_eq!(
        answer(&profile.database, &kept[99]),
        only(1, CopyOfRow::Gone)
    );
}

#[test]
fn more_than_a_page_of_ids_is_refused_before_anything_is_read() {
    let profile = Profile::new();
    let ids: Vec<RowId> = (0..=history::MAX_PAGE_ROWS)
        .map(|_| RowId::fresh())
        .collect();

    let refused = states_of_rows(&profile.database, &ids);

    assert!(
        matches!(
            refused,
            Err(StoreError::History(HistoryError::PageSizeOutOfRange))
        ),
        "{refused:?}"
    );
}

#[test]
fn exactly_a_page_of_ids_is_answered() {
    let profile = Profile::new();
    let ids: Vec<RowId> = (0..history::MAX_PAGE_ROWS)
        .map(|_| RowId::fresh())
        .collect();

    let answers = states_of_rows(&profile.database, &ids).unwrap();

    assert_eq!(answers.len(), history::MAX_PAGE_ROWS);
    assert!(
        answers
            .iter()
            .all(|answer| answer == &Ok(RowDelivery::Unknown))
    );
}

#[test]
fn two_equal_texts_have_two_ids_with_their_own_copies() {
    let profile = Profile::new();
    let account = account_a();
    let (_, first) = sent(&profile.database, &account, 1, 1, (1, copy_id(1)));
    let (_, second) = sent(&profile.database, &account, 1, 1, (1, copy_id(2)));

    assert_ne!(first, second);
    assert_eq!(answer(&profile.database, &first), only(1, CopyOfRow::Gone));
    assert_eq!(answer(&profile.database, &second), only(1, CopyOfRow::Gone));
}
