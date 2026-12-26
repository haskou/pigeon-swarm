// SPDX-License-Identifier: AGPL-3.0-only
//! The one new seal of a copy that no acknowledgement answered, and the copy of the next route:
//! the awaiting record becomes the one queued row of the same message, in one transaction, under
//! the queued caps only, once; the copy of the next route takes the place of the queued one under
//! the same id.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::inbox_read::AckReach;
use pigeon_core::outbox::settings::CapKind;
use pigeon_core::outbox::state::{
    Admission, CopyKind, DeliveryState, FailureReason, Round, TransitionRefused, Trigger,
    Unconfirmed,
};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{
    QueuedCopy, Route, SealedBlob, StateBaseKey, acknowledge_in, awaiting_record, delivery_state,
    enqueue_in, finish_in, head_of_line, reroute_in, reseal_in, state_of_copy, terminal_record,
};

use super::support::{
    NOW, SEED_A, address, awaiting_first, awaiting_rows, copy, enqueue, finished_rows, id, key,
    message_copy, queued_rows, reseal_copy, settings, take,
};
use crate::shared::Profile;

const RESEALED: DeliveryState = DeliveryState::Queued(CopyKind::Message(Round::Reseal));

fn refused(from: Option<DeliveryState>, trigger: Trigger) -> StoreError {
    StoreError::Outbox(OutboxError::Transition(TransitionRefused { from, trigger }))
}

#[test]
fn a_copy_awaiting_its_acknowledgement_is_queued_again_as_one_row_of_the_same_message() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);

    profile
        .database
        .transaction(|transaction| {
            reseal_in(
                transaction,
                &all,
                &device,
                &reseal_copy(id(1, 0), NOW + 1, 7),
            )
        })
        .unwrap();

    assert_eq!(
        awaiting_rows(&profile.database),
        0,
        "the awaiting record is gone"
    );
    assert_eq!(queued_rows(&profile.database), 1);
    assert_eq!(finished_rows(&profile.database), 0);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(RESEALED)
    );
    assert_eq!(
        state_of_copy(&profile.database, &id(1, 0)).unwrap(),
        Some(RESEALED)
    );
    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(head.id(), &id(1, 0));
    assert_eq!(head.attempt(), Attempt::Reseal { history_index: 7 });
    assert_eq!(
        head.enqueued_at(),
        NOW + 1,
        "the enqueue time is the one the caller gave"
    );
    assert_eq!(head.blob(), &[4, 5, 6][..], "the blob is the new seal");
}

#[test]
fn the_re_sealed_copy_goes_behind_the_copies_queued_ahead_of_it_at_the_next_sequence() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();

    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 7))
        })
        .unwrap();

    let ahead = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(ahead.id(), &id(1, 1), "the older copy still goes first");
    assert_eq!(ahead.sequence(), 0);
    let names = profile.database.names_with_prefix("outbox.q.v1.").unwrap();
    assert!(names[1].contains(".0000000000000001."), "{names:?}");
}

#[test]
fn a_copy_that_a_node_takes_again_awaits_in_the_re_sealed_round() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 7))
        })
        .unwrap();

    take(&profile.database, &all, &device, &id(1, 0), NOW + 9);

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::Reseal))
    );
    let record = awaiting_record(&profile.database, &device, &id(1, 0))
        .unwrap()
        .unwrap();
    assert_eq!(
        (record.attempt(), record.round(), record.wait().sent_at),
        (Attempt::Reseal { history_index: 7 }, Round::Reseal, NOW + 9)
    );
}

#[test]
fn a_copy_is_sealed_again_at_most_once() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    let again = |at| {
        profile.database.transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), at, 7))
        })
    };
    again(NOW).unwrap();
    take(&profile.database, &all, &device, &id(1, 0), NOW + 9);

    let second = again(NOW + 20);

    assert_eq!(
        second,
        Err(refused(
            Some(DeliveryState::AwaitingAck(Round::Reseal)),
            Trigger::ResealDue
        ))
    );
    assert_eq!(
        awaiting_rows(&profile.database),
        1,
        "the record is untouched"
    );
    assert_eq!(queued_rows(&profile.database), 0);
}

#[test]
fn only_a_copy_that_awaits_its_acknowledgement_is_sealed_again() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW, 7),
    )
    .unwrap();
    let reseal = |message| {
        profile.database.transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(message, NOW, 7))
        })
    };

    assert_eq!(
        reseal(id(1, 0)),
        Err(refused(
            Some(DeliveryState::Queued(CopyKind::Message(Round::First))),
            Trigger::ResealDue
        )),
        "a queued copy is never sealed again: two live copies and a broken ratchet order"
    );
    assert_eq!(
        reseal(id(9, 9)),
        Err(refused(None, Trigger::ResealDue)),
        "no copy at all"
    );
    take(&profile.database, &all, &device, &id(1, 0), NOW + 1);
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &device,
                &id(1, 0),
                Trigger::AgeLimit,
                NOW + 2,
            )
        })
        .unwrap();
    assert_eq!(
        reseal(id(1, 0)),
        Err(refused(
            Some(DeliveryState::Failed(FailureReason::Expired)),
            Trigger::ResealDue
        )),
        "a finished copy is never sealed again"
    );
}

/// The re-seal of copy `id(1, 0)`, text 7, for a mailbox put in `network`.
fn reseal_by_put(network: Vec<u8>) -> QueuedCopy {
    QueuedCopy::new(
        id(1, 0),
        NOW,
        Route::Mailbox { network },
        Attempt::Reseal { history_index: 7 },
        SealedBlob::for_tests(&[4, 5, 6]),
    )
    .unwrap()
}

#[test]
fn a_copy_that_is_not_the_re_seal_of_the_awaiting_one_is_refused_and_nothing_moves() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);

    for wrong in [
        reseal_copy(id(1, 0), NOW, 8),
        // The first attempt is a new seal, not a re-seal.
        message_copy(id(1, 0), NOW, 7),
        reseal_by_put(vec![2]),
    ] {
        let result = profile
            .database
            .transaction(|transaction| reseal_in(transaction, &all, &device, &wrong));
        assert_eq!(result, Err(OutboxError::CopyInvalid.into()));
    }
    assert_eq!(awaiting_rows(&profile.database), 1);
    assert_eq!(queued_rows(&profile.database), 0);
}

#[test]
fn a_re_sealed_copy_is_never_written_by_a_plain_enqueue() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});

    let result = profile.database.transaction(|transaction| {
        enqueue_in(
            transaction,
            &all,
            &device,
            &reseal_copy(id(1, 0), NOW, 7),
            Admission::Message,
        )
    });

    assert_eq!(result, Err(OutboxError::CopyInvalid.into()));
    assert_eq!(queued_rows(&profile.database), 0);
}

#[test]
fn a_full_queue_refuses_the_re_seal_and_the_awaiting_record_stays() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let small = settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
    });
    awaiting_first(&profile.database, &small, &device, id(1, 0), NOW + 5, 7);
    for n in 0..16 {
        enqueue(&profile.database, &small, &device, &copy(id(2, n), NOW)).unwrap();
    }

    let result = profile.database.transaction(|transaction| {
        reseal_in(transaction, &small, &device, &reseal_copy(id(1, 0), NOW, 7))
    });

    assert_eq!(result, Err(OutboxError::OutboxFull(CapKind::Device).into()));
    assert_eq!(
        awaiting_rows(&profile.database),
        1,
        "rolled back: still awaiting"
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
}

#[test]
fn a_re_seal_is_admitted_while_the_awaiting_caps_are_full_and_the_acknowledgement_share_is_passed()
{
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let tight = settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
        values.awaiting_per_account = 16;
        values.awaiting_total = 32;
    });
    awaiting_first(&profile.database, &tight, &device, id(1, 0), NOW + 5, 7);
    // Above the acknowledgement share of 16 queued copies, below every queued cap, and the
    // awaiting room of the account is more than used by 16 other texts.
    for n in 0..15 {
        enqueue(&profile.database, &tight, &device, &copy(id(2, n), NOW)).unwrap();
    }
    for n in 0..15 {
        let other = address(SEED_A, 2, key());
        awaiting_first(
            &profile.database,
            &tight,
            &other,
            id(3, n),
            NOW + 5,
            u64::from(n),
        );
    }
    assert_eq!(awaiting_rows(&profile.database), 16);

    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &tight, &device, &reseal_copy(id(1, 0), NOW, 7))
        })
        .unwrap();

    assert_eq!(
        queued_rows(&profile.database),
        16,
        "a full device queue of 15 plus the re-seal"
    );
}

#[test]
fn an_acknowledgement_that_arrives_while_the_re_sealed_copy_is_queued_ends_it_and_frees_its_row() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 7))
        })
        .unwrap();

    let moved = profile
        .database
        .transaction(|transaction| acknowledge_in(transaction, &all, &device, &id(1, 0), NOW + 8))
        .unwrap();

    assert!(moved);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
    assert_eq!(
        queued_rows(&profile.database),
        0,
        "the second copy is not sent any more"
    );
}

#[test]
fn a_copy_no_acknowledgement_answered_ends_with_the_reason_it_is_given() {
    for (unconfirmed, failed, reason_byte) in [
        (
            Unconfirmed::Unacknowledged,
            FailureReason::Unacknowledged,
            4,
        ),
        (Unconfirmed::Unanswered, FailureReason::Unanswered, 5),
    ] {
        let profile = Profile::new();
        let device = address(SEED_A, 1, key());
        let all = settings(|_| {});
        awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);

        profile
            .database
            .transaction(|transaction| {
                finish_in(
                    transaction,
                    &all,
                    &device,
                    &id(1, 0),
                    Trigger::Unconfirmed(unconfirmed),
                    NOW + 9,
                )
            })
            .unwrap();

        let record = terminal_record(&profile.database, &device, &id(1, 0))
            .unwrap()
            .unwrap();
        assert_eq!(record.state(), DeliveryState::Failed(failed));
        assert_eq!(record.finished_at(), NOW + 9);
        assert_eq!(awaiting_rows(&profile.database), 0);
        let name = &profile.database.names_with_prefix("outbox.t.v1.").unwrap()[0];
        let value = profile.database.get(name).unwrap().unwrap();
        assert_eq!(value.len(), 27);
        assert_eq!((value[17], value[18]), (0x03, reason_byte));
    }
}

#[test]
fn the_re_sealed_round_ends_as_failed_and_is_never_sealed_a_second_time() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 7))
        })
        .unwrap();
    take(&profile.database, &all, &device, &id(1, 0), NOW + 9);

    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &all,
                &device,
                &id(1, 0),
                Trigger::Unconfirmed(Unconfirmed::Unacknowledged),
                NOW + 99,
            )
        })
        .unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Failed(FailureReason::Unacknowledged))
    );
    let after = profile.database.transaction(|transaction| {
        reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 7))
    });
    assert!(matches!(
        after,
        Err(StoreError::Outbox(OutboxError::Transition(_)))
    ));
}

fn route(custodian: u8) -> Route {
    Route::Intro {
        network: vec![1],
        custodian: vec![custodian],
    }
}

#[test]
fn a_copy_of_the_next_route_in_another_network_is_refused_and_the_queued_one_stays() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW, 7),
    )
    .unwrap();
    let elsewhere = Route::Intro {
        network: vec![2],
        custodian: vec![3],
    };

    let result = profile.database.transaction(|transaction| {
        let sealed = SealedBlob::for_tests(&[7, 7]);
        reroute_in(transaction, &all, &device, &id(1, 0), elsewhere, sealed)
    });

    assert_eq!(result, Err(OutboxError::CopyInvalid.into()));
    let head = head_of_line(&profile.database, &device, |_| false).unwrap();
    assert_eq!(head.copy.unwrap().route().network(), [1]);
}

/// Where the message copy `id(1, 0)` of `device` may be acknowledged, once a node took it.
fn awaited_in(profile: &Profile, device: &SessionRecordAddress) -> AckReach {
    take(
        &profile.database,
        &settings(|_| {}),
        device,
        &id(1, 0),
        NOW + 9,
    );
    let record = awaiting_record(&profile.database, device, &id(1, 0));
    let record = record.unwrap().unwrap();
    assert_eq!(record.ack_place().network, [1]);
    record.ack_place().reach
}

#[test]
fn a_message_that_had_a_copy_by_intro_awaits_in_every_network_whatever_carried_it_last() {
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    let put = || Route::Mailbox { network: vec![1] };
    let reseal = |profile: &Profile| {
        profile.database.transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_by_put(vec![1]))
        })
    };
    let reroute = |profile: &Profile, route| {
        profile.database.transaction(|transaction| {
            let sealed = SealedBlob::for_tests(&[7, 7]);
            reroute_in(transaction, &all, &device, &id(1, 0), route, sealed)
        })
    };
    let first = message_copy(id(1, 0), NOW, 7);

    let put_alone = Profile::new();
    enqueue(&put_alone.database, &all, &device, &first).unwrap();
    assert_eq!(awaited_in(&put_alone, &device), AckReach::OwnNetwork);
    reseal(&put_alone).unwrap();
    assert_eq!(awaited_in(&put_alone, &device), AckReach::OwnNetwork);

    let by_intro_between = Profile::new();
    enqueue(&by_intro_between.database, &all, &device, &first).unwrap();
    reroute(&by_intro_between, route(3)).unwrap();
    reroute(&by_intro_between, put()).unwrap();
    assert_eq!(
        awaited_in(&by_intro_between, &device),
        AckReach::EveryNetwork
    );
    reseal(&by_intro_between).unwrap();
    assert_eq!(
        awaited_in(&by_intro_between, &device),
        AckReach::EveryNetwork
    );
}

#[test]
fn the_copy_of_the_next_route_takes_the_place_and_the_turn_of_the_queued_copy_under_the_same_id() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW - 30, 7),
    )
    .unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();

    profile
        .database
        .transaction(|transaction| {
            reroute_in(
                transaction,
                &all,
                &device,
                &id(1, 0),
                route(3),
                SealedBlob::for_tests(&[7, 7]),
            )
        })
        .unwrap();

    assert_eq!(queued_rows(&profile.database), 2, "one live copy per id");
    assert_eq!(finished_rows(&profile.database), 0, "no copy ended");
    let names = profile.database.names_with_prefix("outbox.q.v1.").unwrap();
    assert!(names[0].contains(".0000000000000000."), "{names:?}");
    assert!(names[1].contains(".0000000000000001."), "{names:?}");
    let replaced = QueuedCopy::new(
        id(1, 0),
        NOW - 30,
        route(3),
        Attempt::First { history_index: 7 },
        SealedBlob::for_tests(&[7, 7]),
    )
    .unwrap();
    let next = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(
        (next.id(), next.attempt(), next.enqueued_at(), next.blob()),
        (
            replaced.id(),
            replaced.attempt(),
            replaced.enqueued_at(),
            replaced.blob()
        ),
        "first in the queue still: same id, attempt, history index and enqueue time; new route \
         and blob"
    );
    assert!(next.route() == replaced.route());
}

/// The base key of a state that no other copy of the test names.
fn new_state() -> StateBaseKey {
    StateBaseKey::from_bytes(&key().serialize()).unwrap()
}

#[test]
fn the_copy_of_the_next_route_names_the_state_of_its_own_seal_until_a_node_takes_it() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    let text = message_copy(id(1, 0), NOW - 30, 7);
    enqueue(&profile.database, &all, &device, &text).unwrap();
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();
    let state = new_state();
    assert_ne!(text.state(), Some(state));

    profile
        .database
        .transaction(|transaction| {
            let sealed = SealedBlob { bytes: &[7], state };
            reroute_in(transaction, &all, &device, &id(1, 0), route(3), sealed)
        })
        .unwrap();

    let next = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(
        (next.id(), next.state()),
        (&id(1, 0), Some(state)),
        "it keeps its turn and names the state of the new seal"
    );
    take(&profile.database, &all, &device, &id(1, 0), NOW);
    let taken = awaiting_record(&profile.database, &device, &id(1, 0))
        .unwrap()
        .unwrap();
    assert_eq!(taken.state(), state);
}

#[test]
fn a_control_copy_on_the_next_route_still_names_no_state() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(&profile.database, &all, &device, &copy(id(1, 1), NOW)).unwrap();

    profile
        .database
        .transaction(|transaction| {
            let sealed = SealedBlob::for_tests(&[7]);
            reroute_in(transaction, &all, &device, &id(1, 1), route(3), sealed)
        })
        .unwrap();

    let next = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!((next.blob(), next.state()), ([7].as_slice(), None));
}

#[test]
fn a_resealed_copy_awaits_with_the_state_of_its_new_seal_and_two_waits_after_its_text() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    let wait = all.reseal_wait().as_secs();
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW, 7);
    let state = new_state();
    let again = QueuedCopy::new(
        id(1, 0),
        NOW,
        route(3),
        Attempt::Reseal { history_index: 7 },
        SealedBlob { bytes: &[7], state },
    )
    .unwrap();

    profile
        .database
        .transaction(|transaction| reseal_in(transaction, &all, &device, &again))
        .unwrap();
    take(&profile.database, &all, &device, &id(1, 0), NOW + wait - 1);

    let taken = awaiting_record(&profile.database, &device, &id(1, 0))
        .unwrap()
        .unwrap();
    assert_eq!(taken.state(), state);
    assert_eq!(
        (taken.wait().sent_at, taken.wait().due_at),
        (NOW + wait - 1, NOW + 2 * wait)
    );
}

#[test]
fn a_copy_on_the_next_route_is_admitted_while_the_queue_is_full() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let small = settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
    });
    enqueue(
        &profile.database,
        &small,
        &device,
        &message_copy(id(1, 0), NOW, 7),
    )
    .unwrap();
    for n in 1..16 {
        enqueue(&profile.database, &small, &device, &copy(id(2, n), NOW)).unwrap();
    }
    assert_eq!(queued_rows(&profile.database), 16);

    profile
        .database
        .transaction(|transaction| {
            reroute_in(
                transaction,
                &small,
                &device,
                &id(1, 0),
                route(3),
                SealedBlob::for_tests(&[7]),
            )
        })
        .unwrap();

    assert_eq!(
        queued_rows(&profile.database),
        16,
        "it replaces a copy, it adds none"
    );
}

#[test]
fn a_failed_transaction_leaves_the_old_copy_live() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW, 7),
    )
    .unwrap();
    let before = profile.database.names_with_prefix("outbox.q.v1.").unwrap();

    let result = profile.database.transaction(|transaction| {
        reroute_in(
            transaction,
            &all,
            &device,
            &id(1, 0),
            route(3),
            SealedBlob::for_tests(&[7]),
        )?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert_eq!(result, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(
        profile.database.names_with_prefix("outbox.q.v1.").unwrap(),
        before
    );
    assert!(
        head_of_line(&profile.database, &device, |_| false)
            .unwrap()
            .copy
            .unwrap()
            .route()
            == &Route::Mailbox { network: vec![1] }
    );
}

#[test]
fn only_a_queued_copy_goes_on_to_a_next_route() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    let reroute = |message| {
        profile.database.transaction(|transaction| {
            reroute_in(
                transaction,
                &all,
                &device,
                &message,
                route(3),
                SealedBlob::for_tests(&[7]),
            )
        })
    };

    assert_eq!(
        reroute(id(1, 0)),
        Err(refused(
            Some(DeliveryState::AwaitingAck(Round::First)),
            Trigger::Rerouted
        ))
    );
    assert_eq!(reroute(id(8, 8)), Err(refused(None, Trigger::Rerouted)));
    assert_eq!(queued_rows(&profile.database), 0);
}

#[test]
fn the_re_sealed_round_has_no_age_limit_move_because_its_age_was_decided_before_the_seal() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    awaiting_first(&profile.database, &all, &device, id(1, 0), NOW + 5, 7);
    profile
        .database
        .transaction(|transaction| {
            reseal_in(transaction, &all, &device, &reseal_copy(id(1, 0), NOW, 7))
        })
        .unwrap();
    take(&profile.database, &all, &device, &id(1, 0), NOW + 9);

    let result = profile.database.transaction(|transaction| {
        finish_in(
            transaction,
            &all,
            &device,
            &id(1, 0),
            Trigger::AgeLimit,
            NOW + 99,
        )
    });

    assert_eq!(
        result,
        Err(refused(
            Some(DeliveryState::AwaitingAck(Round::Reseal)),
            Trigger::AgeLimit
        ))
    );
    assert_eq!(awaiting_rows(&profile.database), 1);
}
