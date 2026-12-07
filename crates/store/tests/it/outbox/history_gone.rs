// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting a conversation ends, in its own transaction, every copy that carries a text of it:
//! the history index restarts at 0, so no live copy may point at a row of a conversation that is
//! gone. A control copy holds no text and stays.

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{CopyKind, DeliveryState, DropReason, Round};
use pigeon_store::error::StoreError;
use pigeon_store::history::{self, record_sent};
use pigeon_store::outbox::{delivery_state, head_of_line, reseal_in};

use super::support::{
    NOW, SEED_A, SEED_B, account, address, awaiting_first, awaiting_rows, copy, enqueue,
    finished_rows, id, key, message_copy, queued_rows, reseal_copy, settings,
};
use crate::shared::Profile;

const GONE: Option<DeliveryState> = Some(DeliveryState::Dropped(DropReason::HistoryGone));

fn delete(
    profile: &Profile,
    seed: &[u8],
    settings: &OutboxSettings,
    now: u64,
) -> Result<(), StoreError> {
    profile.database.transaction(|transaction| {
        history::delete_conversation(transaction, &account(seed), settings, now)
    })
}

fn sent(profile: &Profile, seed: &[u8], text: &[u8]) -> u64 {
    profile
        .database
        .transaction(|transaction| {
            record_sent(
                transaction,
                &HistorySettings::default(),
                &account(seed),
                5,
                text,
            )
        })
        .unwrap()
}

fn rows_of(profile: &Profile, seed: &[u8]) -> usize {
    history::page(&profile.database, &account(seed), None, 10)
        .unwrap()
        .messages()
        .len()
}

#[test]
fn the_deletion_ends_the_text_copies_of_the_conversation_but_not_the_control_copies() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (one, two) = (address(SEED_A, 1, key()), address(SEED_A, 2, key()));
    let index = sent(&profile, SEED_A, b"hello");
    enqueue(
        &profile.database,
        &all,
        &one,
        &message_copy(id(1, 0), NOW, index),
    )
    .unwrap();
    enqueue(&profile.database, &all, &one, &copy(id(1, 1), NOW)).unwrap();
    awaiting_first(&profile.database, &all, &two, id(2, 1), NOW, index);

    delete(&profile, SEED_A, &all, NOW + 9).unwrap();

    assert_eq!(
        delivery_state(&profile.database, &one, &id(1, 0)).unwrap(),
        GONE
    );
    assert_eq!(
        delivery_state(&profile.database, &two, &id(2, 1)).unwrap(),
        GONE
    );
    assert_eq!(awaiting_rows(&profile.database), 0);
    assert_eq!(queued_rows(&profile.database), 1, "the control copy stays");
    assert_eq!(
        head_of_line(&profile.database, &one)
            .unwrap()
            .copy
            .unwrap()
            .id(),
        &id(1, 1)
    );
    assert_eq!(finished_rows(&profile.database), 2);
    assert_eq!(rows_of(&profile, SEED_A), 0);
}

#[test]
fn a_re_sealed_copy_that_is_queued_is_ended_too() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    let index = sent(&profile, SEED_A, b"hello");
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, index);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(
                transaction,
                &all,
                &device,
                &reseal_copy(id(1, 0), NOW + 1, index),
            )
        })
        .unwrap();
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Message(Round::Reseal)))
    );

    delete(&profile, SEED_A, &all, NOW + 9).unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        GONE
    );
    assert_eq!(
        (
            queued_rows(&profile.database),
            awaiting_rows(&profile.database)
        ),
        (0, 0)
    );
}

#[test]
fn another_conversation_keeps_its_copies_and_its_rows() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (mine, theirs) = (address(SEED_A, 1, key()), address(SEED_B, 1, key()));
    sent(&profile, SEED_A, b"gone");
    sent(&profile, SEED_B, b"kept");
    awaiting_first(&profile.database, &all, &mine, id(1, 0), NOW, 0);
    enqueue(
        &profile.database,
        &all,
        &theirs,
        &message_copy(id(2, 0), NOW, 0),
    )
    .unwrap();
    awaiting_first(&profile.database, &all, &theirs, id(2, 1), NOW, 0);

    delete(&profile, SEED_A, &all, NOW + 9).unwrap();

    assert_eq!(
        delivery_state(&profile.database, &mine, &id(1, 0)).unwrap(),
        GONE
    );
    assert_eq!(
        delivery_state(&profile.database, &theirs, &id(2, 1)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    assert_eq!(
        (
            queued_rows(&profile.database),
            awaiting_rows(&profile.database)
        ),
        (1, 1)
    );
    assert_eq!(rows_of(&profile, SEED_B), 1);
}

#[test]
fn a_failed_deletion_keeps_the_copies_and_the_history() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    sent(&profile, SEED_A, b"text");
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, 0);

    let result = profile.database.transaction(|transaction| {
        history::delete_conversation(transaction, &account(SEED_A), &all, NOW + 9)?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert!(result.is_err());
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    assert_eq!(rows_of(&profile, SEED_A), 1);
}
