// SPDX-License-Identifier: AGPL-3.0-only
//! The queue: a copy comes back by its address, in the order it was enqueued,
//! and never by another address.

use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::state::CopyKind;
use pigeon_core::outbox::state::{Admission, DeliveryState, Trigger};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{check_room, delivery_state, finish_in, head_of_line, queued_accounts};

use super::support::{
    NOW, SEED_A, SEED_B, account, address, awaiting_first, copy, enqueue, enqueue_admitted, id,
    key, message_copy, queued_rows, settings,
};
use crate::shared::Profile;

#[test]
fn an_enqueued_copy_is_read_back_whole_by_its_address() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let queued = copy(id(1, 0), NOW);
    enqueue(&profile.database, &settings(|_| {}), &device, &queued).unwrap();

    let head = head_of_line(&profile.database, &device, |_| false).unwrap();
    assert!(head.copy.as_ref() == Some(&queued));
    assert_eq!(head.malformed_deleted, 0);
    assert_eq!(
        delivery_state(&profile.database, &device, queued.id()).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[test]
fn the_copies_survive_a_restart() {
    let mut profile = Profile::new();
    let device = address(SEED_A, 1, key());
    enqueue(
        &profile.database,
        &settings(|_| {}),
        &device,
        &copy(id(1, 0), NOW),
    )
    .unwrap();
    profile.restart();
    assert!(
        head_of_line(&profile.database, &device, |_| false)
            .unwrap()
            .copy
            .is_some()
    );
}

#[test]
fn a_text_copy_under_the_control_acknowledgement_or_continuation_admission_is_refused() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let text = message_copy(id(1, 0), NOW, 7);

    for admission in [
        Admission::Control,
        Admission::Acknowledgement,
        Admission::Continuation,
    ] {
        assert_eq!(
            enqueue_admitted(
                &profile.database,
                &settings(|_| {}),
                &device,
                &text,
                admission
            ),
            Err(OutboxError::CopyInvalid.into()),
            "{admission:?}"
        );
    }
    assert_eq!(queued_rows(&profile.database), 0, "nothing was written");
}

#[test]
fn the_same_text_copy_under_the_message_admission_is_queued() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let text = message_copy(id(1, 0), NOW, 7);

    enqueue_admitted(
        &profile.database,
        &settings(|_| {}),
        &device,
        &text,
        Admission::Message,
    )
    .unwrap();

    assert_eq!(queued_rows(&profile.database), 1);
}

#[test]
fn a_control_copy_under_the_message_or_continuation_admission_is_refused() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let control = copy(id(1, 0), NOW);

    for admission in [Admission::Message, Admission::Continuation] {
        assert_eq!(
            enqueue_admitted(
                &profile.database,
                &settings(|_| {}),
                &device,
                &control,
                admission
            ),
            Err(OutboxError::CopyInvalid.into()),
            "{admission:?}"
        );
    }
    assert_eq!(queued_rows(&profile.database), 0, "nothing was written");
}

#[test]
fn a_refused_pair_is_refused_before_the_id_is_looked_up() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let queued = copy(id(1, 0), NOW);
    enqueue(&profile.database, &settings(|_| {}), &device, &queued).unwrap();

    let again = enqueue_admitted(
        &profile.database,
        &settings(|_| {}),
        &device,
        &queued,
        Admission::Message,
    );

    assert_eq!(
        again,
        Err(OutboxError::CopyInvalid.into()),
        "the id is queued, so a transition refusal would show if a row were read first"
    );
}

/// Sends and finishes the copies of `device` one head at a time; the ids in the
/// order they came out.
fn drain(profile: &Profile, device: &SessionRecordAddress) -> Vec<MessageId> {
    let all = settings(|_| {});
    let mut order = Vec::new();
    while let Some(copy) = head_of_line(&profile.database, device, |_| false)
        .unwrap()
        .copy
    {
        order.push(*copy.id());
        assert!(order.len() <= 1_000, "a finished copy leaves the line");
        profile
            .database
            .transaction(|transaction| {
                finish_in(
                    transaction,
                    &all,
                    device,
                    copy.id(),
                    Trigger::NodeAccepted,
                    NOW,
                )
            })
            .unwrap();
    }
    order
}

#[test]
fn copies_of_one_second_go_in_the_order_they_were_enqueued_whatever_their_ids() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    let ids = [
        MessageId::from_bytes([0xFF; 16]),
        MessageId::from_bytes([0x80; 16]),
        MessageId::from_bytes([0x00; 16]),
    ];
    for message in ids {
        enqueue(&profile.database, &all, &device, &copy(message, NOW)).unwrap();
    }
    assert_eq!(drain(&profile, &device), ids);
}

#[test]
fn a_clock_moved_back_does_not_reorder_the_copies() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    let ids = [id(1, 0), id(2, 0), id(3, 0)];
    for (message, at) in ids.into_iter().zip([NOW + 300, NOW + 200, NOW + 100]) {
        enqueue(&profile.database, &all, &device, &copy(message, at)).unwrap();
    }
    assert_eq!(drain(&profile, &device), ids);
}

#[test]
fn the_sequence_starts_at_0_counts_up_and_survives_a_reopen() {
    let mut profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    for low in 0..2 {
        enqueue(&profile.database, &all, &device, &copy(id(1, low), NOW)).unwrap();
    }
    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy;
    assert_eq!(head.unwrap().sequence(), 0);

    profile.restart();
    enqueue(&profile.database, &all, &device, &copy(id(1, 2), NOW)).unwrap();
    let all_ids = [id(1, 0), id(1, 1), id(1, 2)];
    assert_eq!(drain(&profile, &device), all_ids);
}

#[test]
fn the_sequence_of_each_copy_is_one_above_the_last_and_is_per_address() {
    let profile = Profile::new();
    let shared_key = key();
    let (one, twelve) = (
        address(SEED_A, 1, shared_key),
        address(SEED_A, 12, shared_key),
    );
    let all = settings(|_| {});
    for low in 0..3 {
        enqueue(&profile.database, &all, &one, &copy(id(1, low), NOW)).unwrap();
    }
    // Another address starts at 0, whatever the first one holds.
    enqueue(&profile.database, &all, &twelve, &copy(id(2, 0), NOW)).unwrap();
    let sequence_of = |device| {
        head_of_line(&profile.database, device, |_| false)
            .unwrap()
            .copy
            .unwrap()
            .sequence()
    };
    assert_eq!(sequence_of(&twelve), 0);
    assert_eq!(sequence_of(&one), 0);
    // Finishing the head moves the next copy to the head with its own sequence.
    let finish = |message: MessageId| {
        profile
            .database
            .transaction(|transaction| {
                finish_in(
                    transaction,
                    &all,
                    &one,
                    &message,
                    Trigger::NodeAccepted,
                    NOW,
                )
            })
            .unwrap();
    };
    finish(id(1, 0));
    assert_eq!(sequence_of(&one), 1);
    finish(id(1, 1));
    assert_eq!(sequence_of(&one), 2);
}

#[test]
fn a_drained_address_starts_again_at_0() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();
    assert_eq!(drain(&profile, &device).len(), 2);

    enqueue(&profile.database, &all, &device, &copy(id(1, 2), NOW)).unwrap();
    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy;
    assert_eq!(head.unwrap().sequence(), 0);
}

#[test]
fn an_id_already_queued_at_any_sequence_is_refused() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW)).unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();
    assert!(
        matches!(
            enqueue(&profile.database, &all, &device, &copy(id(1, 0), NOW + 1)),
            Err(StoreError::Outbox(OutboxError::Transition(_)))
        ),
        "the first copy again, at the sequence after the last"
    );
    // The same id for another address is another copy.
    let other = address(SEED_A, 2, key());
    enqueue(&profile.database, &all, &other, &copy(id(1, 0), NOW)).unwrap();
}

#[test]
fn another_address_never_reads_the_copies_of_this_one_not_even_id_12_for_id_1() {
    let profile = Profile::new();
    let shared_key = key();
    let (one, twelve) = (
        address(SEED_A, 1, shared_key),
        address(SEED_A, 12, shared_key),
    );
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &twelve, &copy(id(12, 0), NOW)).unwrap();

    assert!(
        head_of_line(&profile.database, &one, |_| false)
            .unwrap()
            .copy
            .is_none()
    );
    enqueue(&profile.database, &all, &one, &copy(id(1, 0), NOW)).unwrap();
    assert_eq!(
        head_of_line(&profile.database, &one, |_| false)
            .unwrap()
            .copy
            .unwrap()
            .id(),
        &id(1, 0)
    );
    assert_eq!(
        head_of_line(&profile.database, &twelve, |_| false)
            .unwrap()
            .copy
            .unwrap()
            .id(),
        &id(12, 0)
    );
}

#[test]
fn the_accounts_with_queued_rows_are_found_from_the_names() {
    let profile = Profile::new();
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &address(SEED_A, 1, key()),
        &copy(id(1, 0), NOW),
    )
    .unwrap();

    let held = queued_accounts(&profile.database).unwrap();
    assert!(held.holds_account(&account(SEED_A)));
    assert!(!held.holds_account(&account(SEED_B)));
    assert_eq!(
        (held.len(), held.is_empty(), held.malformed_deleted),
        (1, false, 0)
    );
    assert_eq!(queued_rows(&profile.database), 1);
}

#[test]
fn the_accounts_with_queued_rows_are_counted_one_per_account_and_none_for_an_empty_queue() {
    let profile = Profile::new();
    let none = queued_accounts(&profile.database).unwrap();
    assert_eq!((none.len(), none.is_empty()), (0, true));
    assert!(!none.holds_account(&account(SEED_A)));

    let all = settings(|_| {});
    // Two devices of one account count once; a second account counts again.
    for (seed, number, low) in [(SEED_A, 1, 0), (SEED_A, 2, 1), (SEED_B, 1, 2)] {
        enqueue(
            &profile.database,
            &all,
            &address(seed, number, key()),
            &copy(id(1, low), NOW),
        )
        .unwrap();
    }
    let held = queued_accounts(&profile.database).unwrap();
    assert_eq!((held.len(), held.is_empty()), (2, false));
    assert!(held.holds_account(&account(SEED_A)) && held.holds_account(&account(SEED_B)));
}

#[test]
fn an_account_with_only_awaiting_copies_is_held_but_has_nothing_queued() {
    let profile = Profile::new();
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &address(SEED_A, 1, key()),
        &copy(id(1, 0), NOW),
    )
    .unwrap();
    awaiting_first(
        &profile.database,
        &all,
        &address(SEED_B, 1, key()),
        id(2, 0),
        NOW,
        1,
    );

    let held = queued_accounts(&profile.database).unwrap();

    assert!(held.holds_account(&account(SEED_A)) && held.holds_account(&account(SEED_B)));
    let kinds = held.kinds_by_part();
    let queued = kinds.iter().filter(|(_, kinds)| kinds.queued).count();
    assert_eq!(
        (kinds.len(), queued),
        (2, 1),
        "a copy a node took is not queued"
    );
}

#[test]
fn the_check_before_the_seal_counts_names_and_passes_below_the_cap() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let small = settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
    });
    for low in 0..15 {
        enqueue(&profile.database, &small, &device, &copy(id(1, low), NOW)).unwrap();
    }
    check_room(&profile.database, &small, &device, Admission::Control).unwrap();
}
