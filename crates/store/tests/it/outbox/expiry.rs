// SPDX-License-Identifier: AGPL-3.0-only
//! The age limit of the copies of one account, which needs no node and no active holder: every
//! queued copy of the account that is past the limit ends as `Failed(Expired)` under every
//! address of its range, and the room it held is free again.

use std::collections::BTreeMap;

use pigeon_core::outbox::inbox_read::{MailboxRead, OwnMailboxes};
use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::{Admission, CopyKind, DeliveryState, FailureReason, Round};
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{
    ExpiredCopies, check_room, delivery_state, expire_account_in, head_of_line, reseal_in,
};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, account, address, awaiting_first, copy, enqueue, finished_rows,
    id, key, queued_rows, reseal_copy, settings,
};
use crate::shared::Profile;

const EXPIRED: DeliveryState = DeliveryState::Failed(FailureReason::Expired);

/// Seven days and one hour: past the default age limit of seven days.
const OLD: u64 = NOW - 7 * 24 * 3600 - 3600;

/// Small caps: 16 per device, 16 per account, 32 in total.
fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
    })
}

#[test]
fn every_over_age_copy_of_the_account_ends_under_every_address_and_no_other_copy_does() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (active_key, unlisted_key) = (key(), key());
    // Two devices of the account, and a key that no list names any more.
    let (one, two, unlisted) = (
        address(SEED_A, 1, active_key),
        address(SEED_A, 2, active_key),
        address(SEED_A, 3, unlisted_key),
    );
    let other_account = address(SEED_B, 1, active_key);
    for (device, message, at) in [
        (&one, id(1, 0), OLD),
        (&one, id(1, 1), NOW),
        (&two, id(2, 0), OLD),
        (&unlisted, id(3, 0), OLD),
        (&other_account, id(4, 0), OLD),
    ] {
        enqueue(&profile.database, &all, device, &copy(message, at)).unwrap();
    }

    let expired = profile
        .database
        .transaction(|transaction| {
            expire_account_in(
                transaction,
                &all,
                &account(SEED_A),
                NOW,
                &OwnMailboxes::unread(&[1]),
            )
        })
        .unwrap();

    assert_eq!(
        expired,
        ExpiredCopies {
            ended: 3,
            waiting_for_inbox: 0,
            waiting_elsewhere: 0,
            sendable: 1
        }
    );
    for (device, message) in [(&one, id(1, 0)), (&two, id(2, 0)), (&unlisted, id(3, 0))] {
        assert_eq!(
            delivery_state(&profile.database, device, &message).unwrap(),
            Some(EXPIRED)
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &one, &id(1, 1)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control)),
        "a copy inside its age stays"
    );
    assert_eq!(
        delivery_state(&profile.database, &other_account, &id(4, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control)),
        "another account is not touched"
    );
    assert_eq!(
        (
            queued_rows(&profile.database),
            finished_rows(&profile.database)
        ),
        (2, 3)
    );
}

#[test]
fn a_copy_one_second_inside_its_age_limit_stays_and_one_at_the_limit_ends() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    let limit = all.max_age().as_secs();
    enqueue(
        &profile.database,
        &all,
        &device,
        &copy(id(1, 0), NOW - limit + 1),
    )
    .unwrap();
    enqueue(
        &profile.database,
        &all,
        &device,
        &copy(id(1, 1), NOW - limit),
    )
    .unwrap();

    let expired = profile
        .database
        .transaction(|transaction| {
            expire_account_in(
                transaction,
                &all,
                &account(SEED_A),
                NOW,
                &OwnMailboxes::unread(&[1]),
            )
        })
        .unwrap();

    assert_eq!((expired.ended, expired.sendable), (1, 1));
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 1)).unwrap(),
        Some(EXPIRED)
    );
}

#[test]
fn contacts_whose_copies_expired_no_longer_fill_the_total_cap() {
    let profile = Profile::new();
    let caps = small();
    // Two accounts hold sixteen over-age copies each: the total of 32 is full.
    for (seed, byte) in [(SEED_A, 1), (SEED_B, 2)] {
        let key = key();
        for low in 0..16 {
            let device = address(seed, low / 2 + 1, key);
            enqueue(&profile.database, &caps, &device, &copy(id(byte, low), OLD)).unwrap();
        }
    }
    let third = address(SEED_C, 1, key());
    assert_eq!(
        check_room(&profile.database, &caps, &third, Admission::Control),
        Err(StoreError::Outbox(OutboxError::OutboxFull(CapKind::Total)))
    );

    for seed in [SEED_A, SEED_B] {
        profile
            .database
            .transaction(|transaction| {
                expire_account_in(
                    transaction,
                    &caps,
                    &account(seed),
                    NOW,
                    &OwnMailboxes::unread(&[1]),
                )
            })
            .unwrap();
    }

    assert_eq!(
        check_room(&profile.database, &caps, &third, Admission::Control),
        Ok(())
    );
    enqueue(&profile.database, &caps, &third, &copy(id(9, 0), NOW)).unwrap();
    assert_eq!(queued_rows(&profile.database), 1);
}

const EMPTY_READ: MailboxRead = MailboxRead {
    full: false,
    all_handled: true,
};

#[test]
fn a_copy_sealed_again_may_be_sent_or_end_only_when_the_mailboxes_were_read_to_empty() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, 4);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 4))
        })
        .unwrap();
    let limit = NOW + all.max_age().as_secs();
    let resealed = DeliveryState::Queued(CopyKind::Message(Round::Reseal));
    let unread = OwnMailboxes::unread(&[1]);
    let empty = OwnMailboxes {
        looked: Some(EMPTY_READ),
        ..OwnMailboxes::unread(&[1])
    };
    let counted = |ended, waiting_for_inbox, sendable| ExpiredCopies {
        ended,
        waiting_for_inbox,
        waiting_elsewhere: 0,
        sendable,
    };

    for (now, mailboxes, expected, state) in [
        (limit - 1, &unread, counted(0, 1, 0), resealed),
        (limit - 1, &empty, counted(0, 0, 1), resealed),
        (limit, &unread, counted(0, 1, 0), resealed),
        (limit, &empty, counted(1, 0, 0), EXPIRED),
    ] {
        let done = profile
            .database
            .transaction(|transaction| {
                expire_account_in(transaction, &all, &account(SEED_A), now, mailboxes)
            })
            .unwrap();

        assert_eq!(done, expected);
        assert_eq!(
            delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
            Some(state)
        );
    }
    assert_eq!(queued_rows(&profile.database), 0);
    assert_eq!(finished_rows(&profile.database), 1);
}

#[test]
fn a_held_copy_is_passed_over_and_keeps_its_row() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    for low in 0..3 {
        enqueue(&profile.database, &all, &device, &copy(id(1, low), NOW)).unwrap();
    }
    let head = |held: &[u8]| {
        let held: Vec<_> = held.iter().map(|low| id(1, *low)).collect();
        head_of_line(&profile.database, &device, |copy| held.contains(copy.id()))
            .unwrap()
            .copy
            .map(|copy| *copy.id())
    };

    assert_eq!(head(&[0]), Some(id(1, 1)));
    assert_eq!(head(&[1]), Some(id(1, 0)));
    assert_eq!(head(&[0, 1, 2]), None);
    assert_eq!(queued_rows(&profile.database), 3);
}

#[test]
fn a_copy_of_another_network_is_never_one_to_send_and_ends_at_its_own_limit() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, 4);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 4))
        })
        .unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();
    let limit = NOW + all.max_age().as_secs();
    let in_second = |of_first| OwnMailboxes {
        looked: Some(EMPTY_READ),
        recorded: BTreeMap::from([(vec![1], of_first), (vec![2], None)]),
        ..OwnMailboxes::unread(&[2])
    };
    // The copy sealed again went by intro first, so the mailbox of the drained network counts too.
    let both = OwnMailboxes {
        recorded: BTreeMap::from([(vec![1], Some(limit)), (vec![2], Some(limit))]),
        ..in_second(None)
    };
    let counted = |ended, waiting_elsewhere| ExpiredCopies {
        ended,
        waiting_elsewhere,
        ..ExpiredCopies::default()
    };

    for (now, mailboxes, expected) in [
        (limit - 1, &in_second(None), counted(0, 0)),
        (limit, &in_second(None), counted(1, 1)),
        (limit, &in_second(Some(limit)), counted(0, 1)),
        (limit, &both, counted(1, 0)),
    ] {
        let done = profile
            .database
            .transaction(|transaction| {
                expire_account_in(transaction, &all, &account(SEED_A), now, mailboxes)
            })
            .unwrap();

        assert_eq!(done, expected);
    }
    assert_eq!(queued_rows(&profile.database), 0);
}
