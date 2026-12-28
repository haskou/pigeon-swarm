// SPDX-License-Identifier: AGPL-3.0-only
//! A text kept until its keys arrive: the pending rows and their reads, the caps of a keep, the
//! one move of a pending text to a queued copy (the kept admission), the ends of a pending text
//! and the drops that cover it.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_core::outbox::state::{
    Admission, CopyKind, DeliveryState, DropReason, FailureReason, Round, Trigger,
};
use pigeon_store::error::{OutboxError, StoreError};
use pigeon_store::outbox::{
    PendingCopy, QueuedCopy, Route, SealedBlob, check_room, delivery_state, drop_address_in,
    drop_every_copy_in, drop_keys_in, drop_outside_in, drop_queued_for_account, finish_in,
    head_of_line, keep_pending_in, pending_of_address, queued_accounts, reseal_in, state_of_copy,
    terminal_record,
};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, account, address, awaiting_first, awaiting_rows, copy,
    copy_of_len, enqueue, enqueue_admitted, finished_rows, id, keep, key, message_copy,
    pending_copy, pending_rows, queued_rows, reseal_copy, settings, take,
};
use crate::shared::Profile;

type Address = pigeon_crypto::session::record::SessionRecordAddress;

const PENDING: Option<DeliveryState> = Some(DeliveryState::Pending);
const QUEUED_FIRST: Option<DeliveryState> =
    Some(DeliveryState::Queued(CopyKind::Message(Round::First)));

const fn full(which: CapKind) -> StoreError {
    StoreError::Outbox(OutboxError::OutboxFull(which))
}

const INVALID: StoreError = StoreError::Outbox(OutboxError::CopyInvalid);

/// Small caps: 16 per device, 16 per account, 32 in total.
fn small() -> OutboxSettings {
    settings(|values| {
        values.per_device = 16;
        values.per_account = 16;
        values.total = 32;
    })
}

/// The kept admission of the copy `id` of `address`, in a transaction of its own.
fn seal(
    profile: &Profile,
    settings: &OutboxSettings,
    address: &Address,
    copy: &QueuedCopy,
) -> Result<(), StoreError> {
    enqueue_admitted(&profile.database, settings, address, copy, Admission::Kept)
}

#[test]
fn a_kept_text_reads_back_pending_in_the_order_it_was_kept_and_holds_no_text() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 1), NOW, 4),
    )
    .unwrap();
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 0), NOW + 1, 5),
    )
    .unwrap();

    let read = pending_of_address(&profile.database, &device).unwrap();

    let order: Vec<_> = read
        .copies
        .iter()
        .map(|text| {
            (
                *text.id(),
                text.sequence(),
                text.enqueued_at(),
                text.history_index(),
            )
        })
        .collect();
    assert_eq!(
        order,
        vec![(id(1, 1), 0, NOW, 4), (id(1, 0), 1, NOW + 1, 5)],
        "the order they were kept, not the order of the ids"
    );
    assert_eq!(read.copies[0].network(), &[1]);
    assert_eq!(read.malformed_deleted, 0);
    assert_eq!(pending_rows(&profile.database), 2);
    assert_eq!(queued_rows(&profile.database), 0);
    for name in profile.database.names_with_prefix("outbox.p.v1.").unwrap() {
        let value = profile.database.get(&name).unwrap().unwrap();
        assert!(
            value.len() <= 297,
            "a pending value is the fixed part and a network id only"
        );
    }
}

#[test]
fn a_pending_text_reads_as_pending_by_address_and_by_id() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    keep(
        &profile.database,
        &settings(|_| {}),
        &device,
        pending_copy(id(1, 0), NOW, 0),
    )
    .unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
    assert_eq!(
        state_of_copy(&profile.database, &id(1, 0)).unwrap(),
        PENDING
    );
    assert_eq!(state_of_copy(&profile.database, &id(1, 1)).unwrap(), None);
    assert!(
        head_of_line(&profile.database, &device, |_| false)
            .unwrap()
            .copy
            .is_none()
    );
}

#[test]
fn an_account_with_only_a_pending_text_is_listed_so_the_drain_looks_at_it() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    keep(
        &profile.database,
        &settings(|_| {}),
        &device,
        pending_copy(id(1, 0), NOW, 0),
    )
    .unwrap();

    let held = queued_accounts(&profile.database).unwrap();

    assert!(held.holds_account(&account(SEED_A)));
    assert_eq!(
        (
            pending_rows(&profile.database),
            queued_rows(&profile.database)
        ),
        (1, 0),
        "the only row of the account is a pending text"
    );
    assert!(!held.kinds_by_part()[0].1.queued);
    assert!(!held.holds_account(&account(SEED_B)));
    assert_eq!((held.len(), held.is_empty()), (1, false));
}

#[test]
fn a_message_id_that_a_copy_already_has_is_never_kept_again() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW, 0),
    )
    .unwrap();
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 1), NOW, 1),
    )
    .unwrap();
    awaiting_first(&profile.database, &all, &device, id(1, 2), NOW, 2);

    for taken in [id(1, 0), id(1, 1), id(1, 2)] {
        let refused = keep(
            &profile.database,
            &all,
            &device,
            pending_copy(taken, NOW, 3),
        );
        assert!(
            matches!(refused, Err(StoreError::Outbox(OutboxError::Transition(_)))),
            "{taken:?}"
        );
    }
    assert_eq!(pending_rows(&profile.database), 1);
}

#[test]
fn the_per_device_cap_counts_the_pending_and_the_queued_rows_at_n_minus_one_n_and_n_plus_one() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..8 {
        enqueue(&profile.database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }
    for low in 8..15 {
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(1, low), NOW, 0),
        )
        .unwrap();
    }
    // 15 held: one more fits, then the device is full for a keep and for a send.
    keep(
        &profile.database,
        &small(),
        &device,
        pending_copy(id(1, 15), NOW, 0),
    )
    .unwrap();
    assert_eq!(
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(1, 16), NOW, 0)
        ),
        Err(full(CapKind::Device))
    );
    assert_eq!(
        enqueue(&profile.database, &small(), &device, &copy(id(1, 17), NOW)),
        Err(full(CapKind::Device)),
        "a pending row takes the place of a queued copy for every other copy"
    );
    assert_eq!(
        check_room(&profile.database, &small(), &device, Admission::Message),
        Err(full(CapKind::Device))
    );
    assert_eq!(
        (
            queued_rows(&profile.database),
            pending_rows(&profile.database)
        ),
        (8, 8)
    );
}

#[test]
fn the_account_and_total_caps_count_pending_rows_and_a_keep_that_passes_one_writes_nothing() {
    let profile = Profile::new();
    let shared = key();
    // 15 held by account A over devices 1 and 2 (8 queued, 7 pending), one place left.
    for low in 0..8 {
        let device = address(SEED_A, 1, shared);
        enqueue(&profile.database, &small(), &device, &copy(id(1, low), NOW)).unwrap();
    }
    for low in 8..15 {
        let device = address(SEED_A, 2, shared);
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(1, low), NOW, 0),
        )
        .unwrap();
    }
    let (one, two) = (address(SEED_A, 1, shared), address(SEED_A, 2, shared));
    let both = profile.database.transaction(|transaction| {
        keep_pending_in(
            transaction,
            &small(),
            &[
                (one.clone(), pending_copy(id(2, 0), NOW, 0)),
                (two.clone(), pending_copy(id(2, 1), NOW, 0)),
            ],
        )
    });
    assert_eq!(
        both,
        Err(full(CapKind::Account)),
        "two keeps need two places, one is left"
    );
    assert_eq!(
        pending_rows(&profile.database),
        7,
        "nothing of the set is written"
    );
    keep(
        &profile.database,
        &small(),
        &one,
        pending_copy(id(2, 0), NOW, 0),
    )
    .unwrap();

    // The total: 16 of account A and 15 of account B make 31, one more fits, then no more.
    for low in 0..15 {
        let device = address(SEED_B, 1 + low / 8, shared);
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(3, low), NOW, 0),
        )
        .unwrap();
    }
    let other = address(SEED_C, 1, shared);
    keep(
        &profile.database,
        &small(),
        &other,
        pending_copy(id(4, 0), NOW, 0),
    )
    .unwrap();
    assert_eq!(
        keep(
            &profile.database,
            &small(),
            &other,
            pending_copy(id(4, 1), NOW, 0)
        ),
        Err(full(CapKind::Total))
    );
}

#[test]
fn the_byte_cap_counts_the_stored_length_of_a_pending_row() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let largest = pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
    let sixteen = settings(|values| {
        values.bytes = 16 * pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES as u64;
    });
    for low in 0..16 {
        enqueue(
            &profile.database,
            &sixteen,
            &device,
            &copy_of_len(id(1, low), NOW, largest),
        )
        .unwrap();
    }
    // 8688 bytes are left; the value of a control copy is its blob and 49 bytes, a pending value
    // with a one-byte network id is 43 bytes: a filler of 8 596 bytes leaves exactly one pending
    // row.
    enqueue(
        &profile.database,
        &sixteen,
        &device,
        &copy_of_len(id(1, 99), NOW, 8596),
    )
    .unwrap();
    let other = address(SEED_A, 2, key());
    assert_eq!(
        keep(
            &profile.database,
            &sixteen,
            &other,
            pending_copy(id(2, 0), NOW, 0)
        )
        .map(|()| 43),
        Ok(43),
        "43 bytes left, 43 bytes kept: the cap is reached exactly"
    );
    assert_eq!(
        keep(
            &profile.database,
            &sixteen,
            &other,
            pending_copy(id(2, 1), NOW, 0)
        ),
        Err(full(CapKind::Bytes))
    );
    assert_eq!(pending_rows(&profile.database), 1);
}

#[test]
fn a_keep_refused_by_a_cap_rolls_back_the_writes_beside_it() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..16 {
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(1, low), NOW, 0),
        )
        .unwrap();
    }
    let refused: Result<(), StoreError> = profile.database.transaction(|transaction| {
        transaction.put_if_absent("beside.the.text", b"row")?;
        keep_pending_in(
            transaction,
            &small(),
            &[(device.clone(), pending_copy(id(1, 99), NOW, 0))],
        )
    });
    assert_eq!(refused, Err(full(CapKind::Device)));
    assert_eq!(profile.database.get("beside.the.text").unwrap(), None);
    assert_eq!(pending_rows(&profile.database), 16);
}

#[test]
fn a_pending_text_becomes_a_queued_copy_under_the_same_id_through_the_kept_admission() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW - 5, 9),
    )
    .unwrap();
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 1), NOW, 4),
    )
    .unwrap();

    seal(&profile, &all, &device, &message_copy(id(1, 1), NOW, 4)).unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 1)).unwrap(),
        QUEUED_FIRST
    );
    assert_eq!(
        (
            pending_rows(&profile.database),
            queued_rows(&profile.database)
        ),
        (0, 2)
    );
    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(head.id(), &id(1, 0), "the older copy still goes first");
    let names = profile.database.names_with_prefix("outbox.q.v1.").unwrap();
    assert!(
        names.last().unwrap().contains(&format!(".{:016x}.", 1)),
        "the next sequence"
    );
    assert_eq!(finished_rows(&profile.database), 0, "a move ends nothing");
}

#[test]
fn a_message_copy_is_refused_for_every_pair_but_the_first_round_of_a_text_and_writes_nothing() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 0), NOW, 4),
    )
    .unwrap();
    let control = copy(id(1, 0), NOW);
    let resealed = reseal_copy(id(1, 0), NOW, 4);

    for refused in [&control, &resealed] {
        assert_eq!(seal(&profile, &all, &device, refused), Err(INVALID));
    }

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
    assert_eq!(
        (
            pending_rows(&profile.database),
            queued_rows(&profile.database)
        ),
        (1, 0)
    );
}

#[test]
fn a_message_copy_whose_id_is_not_pending_at_its_address_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let (device, other) = (address(SEED_A, 1, key()), address(SEED_A, 2, key()));
    let all = settings(|_| {});
    keep(
        &profile.database,
        &all,
        &other,
        pending_copy(id(1, 5), NOW, 4),
    )
    .unwrap();
    enqueue(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW, 4),
    )
    .unwrap();
    awaiting_first(&profile.database, &all, &device, id(1, 1), NOW, 4);

    // No row, a pending text of another address, a queued copy, an awaiting copy.
    for (target, wanted) in [
        (&device, id(1, 9)),
        (&device, id(1, 5)),
        (&device, id(1, 0)),
        (&device, id(1, 1)),
    ] {
        assert_eq!(
            seal(&profile, &all, target, &message_copy(wanted, NOW, 4)),
            Err(INVALID)
        );
    }
    assert_eq!(
        delivery_state(&profile.database, &other, &id(1, 5)).unwrap(),
        PENDING
    );
    assert_eq!(pending_rows(&profile.database), 1);
}

#[test]
fn a_message_copy_carries_the_history_index_the_enqueue_time_and_the_network_of_its_pending_row() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 0), NOW, 4),
    )
    .unwrap();

    assert_eq!(
        seal(&profile, &all, &device, &message_copy(id(1, 0), NOW, 5)),
        Err(INVALID)
    );
    assert_eq!(
        seal(&profile, &all, &device, &message_copy(id(1, 0), NOW + 1, 4)),
        Err(INVALID),
        "a move never refreshes the age of the text"
    );
    let in_another_network = QueuedCopy::new(
        id(1, 0),
        NOW,
        Route::Mailbox { network: vec![2] },
        Attempt::First { history_index: 4 },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    assert_eq!(
        seal(&profile, &all, &device, &in_another_network),
        Err(INVALID)
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
    seal(&profile, &all, &device, &message_copy(id(1, 0), NOW, 4)).unwrap();
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        QUEUED_FIRST
    );
}

#[test]
fn a_fresh_copy_never_takes_the_id_of_a_pending_text() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    keep(
        &profile.database,
        &all,
        &device,
        pending_copy(id(1, 0), NOW, 4),
    )
    .unwrap();

    for (admission, fresh) in [
        (Admission::Message, message_copy(id(1, 0), NOW, 4)),
        (Admission::Control, copy(id(1, 0), NOW)),
        (Admission::Continuation, reseal_copy(id(1, 0), NOW, 4)),
    ] {
        let refused = enqueue_admitted(&profile.database, &all, &device, &fresh, admission);
        assert!(
            matches!(
                refused,
                Err(StoreError::Outbox(
                    OutboxError::CopyInvalid | OutboxError::Transition(_)
                ))
            ),
            "{admission:?}"
        );
    }
    let by_message = enqueue_admitted(
        &profile.database,
        &all,
        &device,
        &message_copy(id(1, 0), NOW, 4),
        Admission::Message,
    );
    assert!(matches!(
        by_message,
        Err(StoreError::Outbox(OutboxError::Transition(_)))
    ));
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
    assert_eq!(
        (
            pending_rows(&profile.database),
            queued_rows(&profile.database)
        ),
        (1, 0)
    );
}

#[test]
fn a_move_adds_no_count_so_a_full_account_and_a_full_total_still_seal_what_they_hold() {
    let profile = Profile::new();
    let shared = key();
    let device = address(SEED_A, 1, shared);
    // 16 held by one device: the account cap and the device cap are both reached.
    for low in 0..16 {
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(1, low), NOW, u64::from(low)),
        )
        .unwrap();
    }
    assert_eq!(
        check_room(&profile.database, &small(), &device, Admission::Message),
        Err(full(CapKind::Device))
    );
    check_room(&profile.database, &small(), &device, Admission::Kept).unwrap();

    seal(&profile, &small(), &device, &message_copy(id(1, 7), NOW, 7)).unwrap();

    assert_eq!(
        (
            pending_rows(&profile.database),
            queued_rows(&profile.database)
        ),
        (15, 1),
        "the counts stay equal: 16 held before, 16 held after"
    );
    assert_eq!(
        enqueue(&profile.database, &small(), &device, &copy(id(2, 0), NOW)),
        Err(full(CapKind::Device))
    );
}

#[test]
fn a_move_refused_by_the_awaiting_cap_leaves_the_pending_text_and_the_check_before_any_fetch_says_so()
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
    let other = address(SEED_A, 2, key());
    for low in 0..16 {
        awaiting_first(&profile.database, &tight, &other, id(5, low), NOW, 0);
    }
    assert_eq!(awaiting_rows(&profile.database), 16);
    keep(
        &profile.database,
        &tight,
        &device,
        pending_copy(id(1, 0), NOW, 4),
    )
    .unwrap();

    assert_eq!(
        check_room(&profile.database, &tight, &device, Admission::Kept),
        Err(full(CapKind::AwaitingAccount))
    );
    assert_eq!(
        seal(&profile, &tight, &device, &message_copy(id(1, 0), NOW, 4)),
        Err(full(CapKind::AwaitingAccount))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
    assert_eq!(pending_rows(&profile.database), 1);
}

#[test]
fn a_move_refused_by_the_byte_cap_rolls_back_with_the_pending_text_in_place() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let largest = pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
    let sixteen = settings(|values| {
        values.bytes = 16 * pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES as u64;
    });
    keep(
        &profile.database,
        &sixteen,
        &device,
        pending_copy(id(1, 0), NOW, 4),
    )
    .unwrap();
    let other = address(SEED_A, 2, key());
    for low in 0..16 {
        enqueue(
            &profile.database,
            &sixteen,
            &other,
            &copy_of_len(id(2, low), NOW, largest),
        )
        .unwrap();
    }
    // 8688 left minus the 43 bytes of the pending row; a filler leaves 41 bytes: the move frees 43
    // and needs 85 (the value of a text with a three-byte blob), a net 42.
    enqueue(
        &profile.database,
        &sixteen,
        &other,
        &copy_of_len(id(2, 99), NOW, 8688 - 43 - 41 - 49),
    )
    .unwrap();

    let refused: Result<(), StoreError> = profile.database.transaction(|transaction| {
        transaction.put_if_absent("beside.the.move", b"session")?;
        pigeon_store::outbox::enqueue_in(
            transaction,
            &sixteen,
            &device,
            &message_copy(id(1, 0), NOW, 4),
            Admission::Kept,
        )
    });

    assert_eq!(refused, Err(full(CapKind::Bytes)));
    assert_eq!(profile.database.get("beside.the.move").unwrap(), None);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
    assert_eq!(pending_rows(&profile.database), 1);
}

#[test]
fn a_move_that_fits_by_one_byte_is_stored() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let largest = pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
    let sixteen = settings(|values| {
        values.bytes = 16 * pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES as u64;
    });
    keep(
        &profile.database,
        &sixteen,
        &device,
        pending_copy(id(1, 0), NOW, 4),
    )
    .unwrap();
    let other = address(SEED_A, 2, key());
    for low in 0..16 {
        enqueue(
            &profile.database,
            &sixteen,
            &other,
            &copy_of_len(id(2, low), NOW, largest),
        )
        .unwrap();
    }
    enqueue(
        &profile.database,
        &sixteen,
        &other,
        &copy_of_len(id(2, 99), NOW, 8688 - 43 - 42 - 49),
    )
    .unwrap();

    seal(&profile, &sixteen, &device, &message_copy(id(1, 0), NOW, 4)).unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        QUEUED_FIRST
    );
}

#[test]
fn a_pending_text_ends_as_expired_or_dropped_and_never_as_sent() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    let all = settings(|_| {});
    let end = |profile: &Profile, wanted: &pigeon_core::outbox::MessageId, trigger| {
        profile.database.transaction(|transaction| {
            finish_in(transaction, &all, &device, wanted, trigger, NOW + 9)
        })
    };
    for low in 0..4 {
        keep(
            &profile.database,
            &all,
            &device,
            pending_copy(id(1, low), NOW, 0),
        )
        .unwrap();
    }

    end(&profile, &id(1, 0), Trigger::AgeLimit).unwrap();
    end(
        &profile,
        &id(1, 1),
        Trigger::Dropped(DropReason::HistoryGone),
    )
    .unwrap();
    end(
        &profile,
        &id(1, 2),
        Trigger::Dropped(DropReason::DeviceNotActive),
    )
    .unwrap();

    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 0)).unwrap(),
        Some(DeliveryState::Failed(FailureReason::Expired))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 1)).unwrap(),
        Some(DeliveryState::Dropped(DropReason::HistoryGone))
    );
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 2)).unwrap(),
        Some(DeliveryState::Dropped(DropReason::DeviceNotActive))
    );
    assert!(matches!(
        end(&profile, &id(1, 3), Trigger::NodeAccepted),
        Err(StoreError::Outbox(OutboxError::Transition(_)))
    ));
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1, 3)).unwrap(),
        PENDING
    );
    assert_eq!(pending_rows(&profile.database), 1);
    assert_eq!(
        finished_rows(&profile.database),
        3,
        "the end record of each, 27 bytes"
    );
}

#[test]
fn every_range_drop_covers_the_pending_texts_and_writes_the_reason_of_each() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (revoked_key, kept_key) = (key(), key());
    let (revoked, same_key_other_id, other_key, other_account) = (
        address(SEED_A, 1, revoked_key),
        address(SEED_A, 2, revoked_key),
        address(SEED_A, 3, kept_key),
        address(SEED_B, 1, kept_key),
    );
    for (low, device) in [&revoked, &same_key_other_id, &other_key, &other_account]
        .into_iter()
        .enumerate()
    {
        keep(
            &profile.database,
            &all,
            device,
            pending_copy(id(1, u8::try_from(low).unwrap()), NOW, 0),
        )
        .unwrap();
    }
    let ended = |profile: &Profile, device, low: u8| {
        delivery_state(&profile.database, device, &id(1, low)).unwrap()
    };

    profile
        .database
        .transaction(|transaction| {
            drop_keys_in(
                transaction,
                &all,
                &account(SEED_A),
                &[revoked_key],
                DropReason::Revoked,
                NOW,
            )
        })
        .unwrap();
    assert_eq!(
        ended(&profile, &revoked, 0),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
    assert_eq!(
        ended(&profile, &same_key_other_id, 1),
        Some(DeliveryState::Dropped(DropReason::Revoked)),
        "one key under two ids"
    );
    assert_eq!(ended(&profile, &other_key, 2), PENDING);

    profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &all,
                &other_key,
                DropReason::DeviceNotActive,
                NOW,
            )
        })
        .unwrap();
    assert_eq!(
        ended(&profile, &other_key, 2),
        Some(DeliveryState::Dropped(DropReason::DeviceNotActive))
    );
    assert_eq!(ended(&profile, &other_account, 3), PENDING);

    profile
        .database
        .transaction(|transaction| {
            drop_queued_for_account(
                transaction,
                &all,
                &account(SEED_B),
                DropReason::AccountSealed,
                NOW,
            )
        })
        .unwrap();
    assert_eq!(
        ended(&profile, &other_account, 3),
        Some(DeliveryState::Dropped(DropReason::AccountSealed))
    );
    assert_eq!(pending_rows(&profile.database), 0);
    assert_eq!(finished_rows(&profile.database), 4);
}

#[test]
fn a_pending_text_under_an_address_that_is_not_kept_is_dropped_and_the_kept_one_stays() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (holder, old_holder) = (address(SEED_A, 1, key()), address(SEED_A, 1, key()));
    keep(
        &profile.database,
        &all,
        &holder,
        pending_copy(id(1, 0), NOW, 0),
    )
    .unwrap();
    keep(
        &profile.database,
        &all,
        &old_holder,
        pending_copy(id(1, 1), NOW, 0),
    )
    .unwrap();
    awaiting_first(&profile.database, &all, &old_holder, id(1, 2), NOW, 0);

    let removed = profile
        .database
        .transaction(|transaction| {
            drop_outside_in(
                transaction,
                &all,
                &account(SEED_A),
                std::slice::from_ref(&holder),
                DropReason::DeviceNotActive,
                NOW,
            )
        })
        .unwrap();

    assert_eq!(removed, 2);
    assert_eq!(
        delivery_state(&profile.database, &holder, &id(1, 0)).unwrap(),
        PENDING
    );
    for dropped in [id(1, 1), id(1, 2)] {
        assert_eq!(
            delivery_state(&profile.database, &old_holder, &dropped).unwrap(),
            Some(DeliveryState::Dropped(DropReason::DeviceNotActive))
        );
    }
}

/// One copy of every kind and round that waits under `device`: its id is `id(1, low)`, by its place
/// in [`WAITING_ENDS`].
fn plant_every_waiting_copy(profile: &Profile, all: &OutboxSettings, device: &Address) {
    let database = &profile.database;
    let reseal = |message| {
        database
            .transaction(|transaction| {
                reseal_in(transaction, all, device, &reseal_copy(message, NOW, 0))
            })
            .unwrap();
    };
    keep(database, all, device, pending_copy(id(1, 0), NOW, 0)).unwrap();
    enqueue(database, all, device, &copy(id(1, 1), NOW)).unwrap();
    enqueue(database, all, device, &message_copy(id(1, 2), NOW, 0)).unwrap();
    awaiting_first(database, all, device, id(1, 3), NOW, 0);
    reseal(id(1, 3));
    awaiting_first(database, all, device, id(1, 4), NOW, 0);
    awaiting_first(database, all, device, id(1, 5), NOW, 0);
    reseal(id(1, 5));
    take(database, all, device, &id(1, 5), NOW);
}

/// Each copy of [`plant_every_waiting_copy`] before and after this device is removed.
const WAITING_ENDS: [(DeliveryState, DeliveryState); 6] = [
    (
        DeliveryState::Pending,
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent),
    ),
    (
        DeliveryState::Queued(CopyKind::Control),
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued),
    ),
    (
        DeliveryState::Queued(CopyKind::Message(Round::First)),
        DeliveryState::Dropped(DropReason::OwnDeviceRemovedQueued),
    ),
    (
        DeliveryState::Queued(CopyKind::Message(Round::Reseal)),
        DeliveryState::Sent,
    ),
    (
        DeliveryState::AwaitingAck(Round::First),
        DeliveryState::Sent,
    ),
    (
        DeliveryState::AwaitingAck(Round::Reseal),
        DeliveryState::Sent,
    ),
];

/// The states of the copies of [`plant_every_waiting_copy`] under `device`.
fn states_of_waiting(profile: &Profile, device: &Address) -> Vec<Option<DeliveryState>> {
    (0..6)
        .map(|low| delivery_state(&profile.database, device, &id(1, low)).unwrap())
        .collect()
}

#[test]
fn a_removed_device_of_this_profile_ends_every_pending_queued_and_awaiting_copy_of_every_account() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let (one, two) = (address(SEED_A, 1, key()), address(SEED_B, 1, key()));
    for device in [&one, &two] {
        plant_every_waiting_copy(&profile, &all, device);
        assert_eq!(
            states_of_waiting(&profile, device),
            WAITING_ENDS.map(|(held, _)| Some(held))
        );
    }

    let removed = profile
        .database
        .transaction(|transaction| drop_every_copy_in(transaction, &all, NOW + 1))
        .unwrap();

    assert_eq!(removed, 12);
    assert_eq!(
        (
            pending_rows(&profile.database),
            queued_rows(&profile.database),
            awaiting_rows(&profile.database)
        ),
        (0, 0, 0)
    );
    assert_eq!(finished_rows(&profile.database), 12);
    for device in [&one, &two] {
        assert_eq!(
            states_of_waiting(&profile, device),
            WAITING_ENDS.map(|(_, ended)| Some(ended))
        );
        for low in 0..6 {
            let record = terminal_record(&profile.database, device, &id(1, low));
            assert_eq!(record.unwrap().unwrap().finished_at(), NOW + 1);
        }
    }
    assert!(queued_accounts(&profile.database).unwrap().is_empty());
}

#[test]
fn a_range_drop_for_a_reason_of_the_removal_of_this_device_is_refused_and_removes_nothing() {
    let profile = Profile::new();
    let all = settings(|_| {});
    let device = address(SEED_A, 1, key());
    plant_every_waiting_copy(&profile, &all, &device);
    let refused = Err(StoreError::Outbox(OutboxError::NotAnEnding));

    for reason in [
        DropReason::OwnDeviceRemovedUnsent,
        DropReason::OwnDeviceRemovedQueued,
    ] {
        let by_address = profile
            .database
            .transaction(|transaction| drop_address_in(transaction, &all, &device, reason, NOW));
        assert_eq!(by_address, refused, "{reason:?}");
        let outside = profile.database.transaction(|transaction| {
            drop_outside_in(transaction, &all, &account(SEED_A), &[], reason, NOW)
        });
        assert_eq!(outside, refused, "{reason:?}");
    }

    assert_eq!(
        states_of_waiting(&profile, &device),
        WAITING_ENDS.map(|(held, _)| Some(held))
    );
    assert_eq!(finished_rows(&profile.database), 0);
}

#[test]
fn a_full_outbox_never_blocks_the_drop_of_a_pending_text() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    for low in 0..16 {
        keep(
            &profile.database,
            &small(),
            &device,
            pending_copy(id(1, low), NOW, 0),
        )
        .unwrap();
    }
    let removed = profile
        .database
        .transaction(|transaction| {
            drop_address_in(
                transaction,
                &small(),
                &device,
                DropReason::DeviceNotActive,
                NOW,
            )
        })
        .unwrap();
    assert_eq!(removed, 16);
    keep(
        &profile.database,
        &small(),
        &device,
        pending_copy(id(1, 99), NOW, 0),
    )
    .unwrap();
}

#[test]
fn a_pending_text_is_not_deletable_by_a_generic_writer_or_deleter() {
    let profile = Profile::new();
    let database = &profile.database;
    let device = address(SEED_A, 1, key());
    keep(
        database,
        &settings(|_| {}),
        &device,
        pending_copy(id(1, 0), NOW, 0),
    )
    .unwrap();
    let name = database
        .names_with_prefix("outbox.p.v1.")
        .unwrap()
        .remove(0);

    assert_eq!(database.delete(&name), Err(StoreError::ReservedRecordName));
    assert_eq!(
        database.transaction(|transaction| transaction.delete(&name)),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        database.transaction(|transaction| transaction.put_if_absent(&name, b"x")),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        database.transaction(|transaction| transaction.put_if_absent("outbox.p.v1.x", b"x")),
        Err(StoreError::ReservedRecordName)
    );
    assert_eq!(
        delivery_state(database, &device, &id(1, 0)).unwrap(),
        PENDING
    );
}

#[test]
fn a_pending_text_is_sealed_over_the_route_the_seal_chose_and_not_one_it_was_kept_with() {
    let profile = Profile::new();
    let device = address(SEED_A, 1, key());
    keep(
        &profile.database,
        &settings(|_| {}),
        &device,
        pending_copy(id(1, 0), NOW, 3),
    )
    .unwrap();
    let sealed = QueuedCopy::new(
        id(1, 0),
        NOW,
        Route::Intro {
            network: vec![1],
            custodian: vec![7, 7],
        },
        Attempt::First { history_index: 3 },
        SealedBlob::for_tests(&[9]),
    )
    .unwrap();

    seal(&profile, &settings(|_| {}), &device, &sealed).unwrap();

    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy
        .unwrap();
    assert!(matches!(head.route(), Route::Intro { custodian, .. } if custodian == &[7, 7]));
}

#[test]
fn the_pending_constructor_refuses_a_network_id_the_layout_cannot_hold() {
    assert!(PendingCopy::new(id(1, 0), NOW, 0, Vec::new()).is_err());
    assert!(PendingCopy::new(id(1, 0), NOW, 0, vec![1; 256]).is_err());
    assert!(PendingCopy::new(id(1, 0), NOW, 0, vec![1; 255]).is_ok());
}
