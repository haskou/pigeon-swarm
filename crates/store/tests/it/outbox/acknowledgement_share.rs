// SPDX-License-Identifier: AGPL-3.0-only
//! An acknowledgement copy takes only the lower half of the total cap: once the
//! queued copies reach it, an acknowledgement is refused with a typed cap and
//! nothing queued is dropped, while the user's own text and grant-only copies
//! are still taken up to the whole cap.

use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::Admission;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::database::Database;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{QueuedCopy, Route, check_room, enqueue_acknowledgement_in, reseal_in};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, address, awaiting_first, copy, enqueue, id, key, queued_rows,
    reseal_copy, settings,
};
use crate::shared::Profile;

/// A total cap of 32, so the acknowledgement share is 16.
fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
        values.awaiting_per_account = 16;
        values.awaiting_total = 32;
    })
}

fn acknowledge(
    database: &Database,
    device: &SessionRecordAddress,
    copy_id: MessageId,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        enqueue_acknowledgement_in(transaction, &small(), device, &copy(copy_id, NOW))
    })
}

/// Queues `count` control copies for one device of the account of `SEED_A`.
fn fill(database: &Database, count: u8) {
    let device = address(SEED_A, 1, key());
    for number in 0..count {
        enqueue(database, &small(), &device, &copy(id(1, number), NOW)).unwrap();
    }
}

fn text(copy_id: MessageId) -> QueuedCopy {
    QueuedCopy::new(
        copy_id,
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 0 },
        vec![1, 2, 3],
    )
    .unwrap()
}

#[test]
fn an_acknowledgement_is_taken_while_the_queue_is_below_half_the_total_cap() {
    let profile = Profile::new();
    fill(&profile.database, 15);
    let contact = address(SEED_B, 1, key());

    check_room(
        &profile.database,
        &small(),
        &contact,
        Admission::Acknowledgement,
    )
    .unwrap();
    acknowledge(&profile.database, &contact, id(2, 0)).unwrap();

    assert_eq!(queued_rows(&profile.database), 16);
}

#[test]
fn at_half_the_total_cap_an_acknowledgement_is_refused_and_the_users_copies_are_still_taken() {
    let profile = Profile::new();
    fill(&profile.database, 16);
    let contact = address(SEED_B, 1, key());
    let full = Err(OutboxError::OutboxFull(CapKind::AcknowledgementShare).into());

    assert_eq!(
        check_room(
            &profile.database,
            &small(),
            &contact,
            Admission::Acknowledgement
        ),
        full
    );
    assert_eq!(acknowledge(&profile.database, &contact, id(2, 0)), full);
    assert_eq!(queued_rows(&profile.database), 16, "nothing was dropped");

    check_room(&profile.database, &small(), &contact, Admission::Message).unwrap();
    enqueue(&profile.database, &small(), &contact, &text(id(2, 1))).unwrap();
    check_room(&profile.database, &small(), &contact, Admission::Control).unwrap();
    enqueue(&profile.database, &small(), &contact, &copy(id(2, 2), NOW)).unwrap();
    assert_eq!(queued_rows(&profile.database), 18);
}

#[test]
fn acknowledgements_to_eight_accepted_accounts_leave_the_users_own_sends_room() {
    let profile = Profile::new();
    let seeds: Vec<[u8; 64]> = (0..8).map(|number| [b'a' + number; 64]).collect();
    for (number, seed) in (0u8..).zip(&seeds) {
        for device in 1..=2 {
            let contact = address(seed, device, key());
            acknowledge(&profile.database, &contact, id(number, device)).unwrap();
        }
    }
    assert_eq!(queued_rows(&profile.database), 16);

    let ninth = address(SEED_B, 1, key());
    assert_eq!(
        acknowledge(&profile.database, &ninth, id(9, 0)),
        Err(OutboxError::OutboxFull(CapKind::AcknowledgementShare).into())
    );

    let own = address(SEED_A, 1, key());
    for number in 0..16 {
        enqueue(&profile.database, &small(), &own, &text(id(10, number))).unwrap();
    }
    assert_eq!(
        queued_rows(&profile.database),
        32,
        "the whole total cap was reachable"
    );
}

#[test]
fn an_acknowledgement_that_is_not_a_control_copy_is_refused() {
    let profile = Profile::new();
    let contact = address(SEED_B, 1, key());

    let refused = profile.database.transaction(|transaction| {
        enqueue_acknowledgement_in(transaction, &small(), &contact, &text(id(2, 0)))
    });

    assert_eq!(refused, Err(OutboxError::CopyInvalid.into()));
    assert_eq!(queued_rows(&profile.database), 0);
}

#[test]
fn re_sealed_copies_past_half_the_total_cap_refuse_an_acknowledgement_and_still_go_to_the_whole_cap()
 {
    let profile = Profile::new();
    let (mine, theirs) = (address(SEED_A, 1, key()), address(SEED_B, 1, key()));
    for number in 0..16 {
        awaiting_first(&profile.database, &small(), &mine, id(1, number), NOW, 0);
        awaiting_first(&profile.database, &small(), &theirs, id(2, number), NOW, 0);
    }
    let reseal = |device: &SessionRecordAddress, copy_id: MessageId| {
        profile.database.transaction(|transaction| {
            reseal_in(transaction, &small(), device, &reseal_copy(copy_id, NOW, 0))
        })
    };
    for number in 0..16 {
        reseal(&mine, id(1, number)).unwrap();
    }
    assert_eq!(queued_rows(&profile.database), 16, "the share is used");

    let stranger = address(SEED_C, 1, key());
    let refused = acknowledge(&profile.database, &stranger, id(3, 0));

    assert_eq!(
        refused,
        Err(OutboxError::OutboxFull(CapKind::AcknowledgementShare).into())
    );
    for number in 0..16 {
        reseal(&theirs, id(2, number)).unwrap();
    }
    assert_eq!(
        queued_rows(&profile.database),
        32,
        "the re-seals went up to the whole cap"
    );
}
