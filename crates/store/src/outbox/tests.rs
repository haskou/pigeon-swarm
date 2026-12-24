// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only the unit tests can plant, on a real `SQLCipher` profile: a row
//! that is not the canonical copy of its name is never returned and is deleted,
//! a name with no canonical account is deleted by the account listing, a drop
//! deletes a malformed name with no finished record, and the pruning removes
//! the finished records that are not canonical, and a queue whose largest
//! sequence is planted, which no sequence of calls can reach.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, CopyKind, DeliveryState, DropReason, Round, Trigger};
use pigeon_crypto::mothers;

use super::names::{NameRange, queued_name, terminal_name};
use super::test_support::{Profile, account, address_of, id};
use super::{
    QueuedCopy, Route, SealedBlob, delivery_state, drop_address_in, drop_history_gone_in,
    enqueue_in, expire_account_in, finish_in, head_of_line, prune_terminal_in, queued_accounts,
};
use crate::database::{Database, RawRecords};
use crate::error::{OutboxError, StoreError};

const NOW: u64 = 1_800_000_000;

fn enqueue(
    database: &Database,
    address: &pigeon_crypto::session::record::SessionRecordAddress,
    byte: u8,
) {
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &copy,
                Admission::Control,
            )
        })
        .unwrap();
}

fn plant(database: &Database, name: &str, value: &[u8]) {
    RawRecords::put(database, name, value).unwrap();
}

fn queued_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.q.v1.").unwrap().len()
}

fn finished_rows(database: &Database) -> usize {
    database.names_with_prefix("outbox.t.v1.").unwrap().len()
}

type Damage = fn(Vec<u8>) -> Vec<u8>;

/// Where the attempt byte of a queued value is, after the format, the id, the sequence, the
/// enqueue time, the route, the length 1 and the network id.
const ATTEMPT_AT: usize = 1 + 16 + 8 + 8 + 1 + 1 + 1;

/// Where the state of a text copy is, after the attempt byte and the history index.
const STATE_AT: usize = ATTEMPT_AT + 1 + 8;

const DAMAGES: [(&str, Damage); 10] = [
    ("the format byte of the layout before", |mut value| {
        value[0] = 2;
        value
    }),
    ("an attempt byte no copy has", |mut value| {
        value[ATTEMPT_AT] = 0x03;
        value
    }),
    (
        "an attempt of another kind than the letter of the name",
        |mut value| {
            value[ATTEMPT_AT] = 0x01;
            let state = SealedBlob::for_tests(&[]).state;
            value.splice(STATE_AT..STATE_AT, *state.as_bytes());
            value
        },
    ),
    ("a trailing byte", |mut value| {
        value.push(0);
        value
    }),
    ("an oversized value", |mut value| {
        value.resize(pigeon_core::outbox::MAX_QUEUED_VALUE_BYTES + 1, 0);
        value
    }),
    ("an intro route with no custodian", |mut value| {
        value[1 + 16 + 8 + 8] = 0x02;
        value[1 + 16 + 8 + 8 + 1] = 0;
        value.remove(1 + 16 + 8 + 8 + 2);
        value
    }),
    ("a mailbox route with no network id", |mut value| {
        value[1 + 16 + 8 + 8 + 1] = 0;
        value.remove(1 + 16 + 8 + 8 + 2);
        value
    }),
    ("a sequence that differs from the name", |mut value| {
        value[1 + 16 + 7] = 9;
        value
    }),
    ("a finished record under a queued name", |_| {
        let mut value = vec![1];
        value.extend_from_slice(&[0xEE; 16]);
        value.extend_from_slice(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        value
    }),
    ("an empty value", |_| Vec::new()),
];

#[test]
fn every_malformed_form_is_never_returned_and_is_deleted() {
    let device = address_of(1, mothers::device_auth_public_key());
    for (what, damage) in DAMAGES {
        let profile = Profile::new();
        enqueue(&profile.database, &device, 1);
        let name = queued_name(&device, 0, CopyKind::Control, &id(1));
        let good = profile.database.get(&name).unwrap().unwrap().to_vec();
        plant(&profile.database, &name, &damage(good));

        let head = head_of_line(&profile.database, &device, |_| false).unwrap();

        assert!(head.copy.is_none(), "{what}");
        assert_eq!(head.malformed_deleted, 1, "{what}");
        assert_eq!(queued_rows(&profile.database), 0, "{what}");
    }
}

/// The `now` of the expiry tests: eight days after `NOW`, past the age limit of seven.
const LATER: u64 = NOW + 8 * 24 * 3600;

#[test]
fn an_over_age_row_that_is_not_the_copy_of_its_name_is_not_ended_by_the_expiry() {
    let device = address_of(1, mothers::device_auth_public_key());
    for (what, damage) in DAMAGES {
        let profile = Profile::new();
        enqueue(&profile.database, &device, 1);
        let name = queued_name(&device, 0, CopyKind::Control, &id(1));
        let good = profile.database.get(&name).unwrap().unwrap().to_vec();
        let damaged = damage(good);
        plant(&profile.database, &name, &damaged);

        let expired = profile
            .database
            .transaction(|transaction| {
                expire_account_in(
                    transaction,
                    &OutboxSettings::default(),
                    &account(),
                    LATER,
                    &OwnMailboxes::unread(),
                )
            })
            .unwrap();

        assert_eq!(expired.ended, 0, "{what}");
        assert_eq!(
            profile.database.get(&name).unwrap().map(|row| row.to_vec()),
            Some(damaged),
            "{what}: the row is untouched"
        );
        assert_eq!(finished_rows(&profile.database), 0, "{what}");
    }
}

#[test]
fn an_over_age_copy_under_the_name_of_another_id_is_not_ended_and_the_honest_one_is() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    enqueue(&profile.database, &device, 1);
    let honest = queued_name(&device, 0, CopyKind::Control, &id(1));
    let value = profile.database.get(&honest).unwrap().unwrap().to_vec();
    let other = queued_name(&device, 1, CopyKind::Control, &id(0));
    plant(&profile.database, &other, &value);

    let expired = profile
        .database
        .transaction(|transaction| {
            expire_account_in(
                transaction,
                &OutboxSettings::default(),
                &account(),
                LATER,
                &OwnMailboxes::unread(),
            )
        })
        .unwrap();

    assert_eq!(expired.ended, 1);
    assert_eq!(profile.database.get(&honest).unwrap(), None);
    assert!(profile.database.get(&other).unwrap().is_some());
    assert_eq!(
        delivery_state(&profile.database, &device, &id(0)),
        Err(OutboxError::RecordMalformed.into()),
        "the row of the name is not its copy: no finished record under the id the value contradicts"
    );
    assert_eq!(finished_rows(&profile.database), 1);
}

#[test]
fn a_queued_value_is_read_only_under_the_letter_of_its_own_kind() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    enqueue(&profile.database, &device, 1);
    let first_seal = CopyKind::Message(Round::First);
    let control_name = queued_name(&device, 0, CopyKind::Control, &id(1));
    let mut value = profile
        .database
        .get(&control_name)
        .unwrap()
        .unwrap()
        .to_vec();
    value[ATTEMPT_AT] = 0x01;
    let state = SealedBlob::for_tests(&[]).state;
    value.splice(STATE_AT..STATE_AT, *state.as_bytes());
    plant(&profile.database, &control_name, &value);

    let under_another_letter = delivery_state(&profile.database, &device, &id(1));
    RawRecords::delete(&profile.database, &control_name).unwrap();
    let own_name = queued_name(&device, 0, first_seal, &id(1));
    plant(&profile.database, &own_name, &value);
    let under_its_own = delivery_state(&profile.database, &device, &id(1));

    assert_eq!(
        under_another_letter,
        Err(OutboxError::RecordMalformed.into())
    );
    assert_eq!(under_its_own, Ok(Some(DeliveryState::Queued(first_seal))));
}

#[test]
fn a_copy_stored_under_the_name_of_another_id_is_malformed_and_the_honest_copy_still_comes_out() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    enqueue(&profile.database, &device, 1);
    let honest = queued_name(&device, 0, CopyKind::Control, &id(1));
    let value = profile.database.get(&honest).unwrap().unwrap().to_vec();
    // The same sequence, an id whose name sorts before the honest one.
    let other = queued_name(&device, 0, CopyKind::Control, &id(0));
    plant(&profile.database, &other, &value);

    let head = head_of_line(&profile.database, &device, |_| false).unwrap();

    assert_eq!(head.copy.unwrap().id(), &id(1));
    assert_eq!(head.malformed_deleted, 1);
    assert_eq!(profile.database.get(&other).unwrap(), None);
}

#[test]
fn a_name_with_a_bad_sequence_or_a_bad_kind_letter_is_never_the_head_and_is_deleted() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    enqueue(&profile.database, &device, 1);
    let honest = queued_name(&device, 0, CopyKind::Control, &id(1));
    let value = profile.database.get(&honest).unwrap().unwrap().to_vec();
    let id_hex = "01".repeat(16);
    let junk = [
        format!(
            "outbox.q.v1.{}.000000000000000A.c.{id_hex}",
            device.as_str()
        ),
        format!("outbox.q.v1.{}.0.c.{id_hex}", device.as_str()),
        format!("outbox.q.v1.{}.{id_hex}", device.as_str()),
        format!(
            "outbox.q.v1.{}.0000000000000000.x.{id_hex}",
            device.as_str()
        ),
    ];
    for name in &junk {
        plant(&profile.database, name, &value);
    }

    let head = head_of_line(&profile.database, &device, |_| false).unwrap();

    assert_eq!(head.copy.unwrap().id(), &id(1));
    assert_eq!(head.malformed_deleted, 4);
    assert_eq!(queued_rows(&profile.database), 1);
    for name in &junk {
        assert_eq!(profile.database.get(name).unwrap(), None, "{name}");
    }
}

#[test]
fn a_name_with_no_canonical_account_is_deleted_by_the_account_listing() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    enqueue(&profile.database, &device, 1);
    for junk in ["outbox.q.v1.short", "outbox.q.v1.ZZ.1.2"] {
        plant(&profile.database, junk, b"x");
    }

    let held = queued_accounts(&profile.database).unwrap();

    assert_eq!((held.malformed_deleted, held.len()), (2, 1));
    assert_eq!(queued_rows(&profile.database), 1);
}

#[test]
fn a_drop_deletes_a_malformed_name_in_its_range_with_no_finished_record() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    enqueue(&profile.database, &device, 1);
    let junk = format!("outbox.q.v1.{}.not-an-id", device.as_str());
    plant(&profile.database, &junk, b"junk");

    let removed: Result<usize, StoreError> = profile.database.transaction(|transaction| {
        drop_address_in(
            transaction,
            &OutboxSettings::default(),
            &device,
            DropReason::Revoked,
            NOW,
        )
    });

    assert_eq!(removed, Ok(2));
    assert_eq!(profile.database.get(&junk).unwrap(), None);
    assert_eq!(
        delivery_state(&profile.database, &device, &id(1)),
        Ok(Some(DeliveryState::Dropped(DropReason::Revoked)))
    );
    assert_eq!(
        profile
            .database
            .names_with_prefix("outbox.t.v1.")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn pruning_removes_the_finished_records_that_are_not_canonical() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    let finished = |byte: u8, state: u8| {
        let mut value = vec![1];
        value.extend_from_slice(id(byte).as_bytes());
        value.extend_from_slice(&[state, 0]);
        value.extend_from_slice(&NOW.to_be_bytes());
        value
    };
    plant(
        &profile.database,
        &terminal_name(&device, &id(1)),
        &finished(1, 0x02),
    );
    plant(&profile.database, "outbox.t.v1.junk", b"junk");
    // A value of the right shape whose id is not the id in its name.
    plant(
        &profile.database,
        &terminal_name(&device, &id(9)),
        &finished(1, 0x02),
    );
    // A state byte that no finished record has.
    plant(
        &profile.database,
        &terminal_name(&device, &id(8)),
        &finished(8, 0x01),
    );

    let pruned = profile
        .database
        .transaction(|transaction| prune_terminal_in(transaction, &OutboxSettings::default(), NOW))
        .unwrap();

    assert_eq!(pruned, 3);
    assert_eq!(
        profile.database.names_with_prefix("outbox.t.v1.").unwrap(),
        [terminal_name(&device, &id(1))]
    );
}

/// Plants the canonical copy `byte` of `address` at `sequence`, as a stored copy
/// would be: no sequence of enqueues reaches the largest values.
fn plant_copy(
    database: &Database,
    address: &pigeon_crypto::session::record::SessionRecordAddress,
    sequence: u64,
    byte: u8,
) {
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap();
    plant(
        database,
        &queued_name(address, sequence, CopyKind::Control, copy.id()),
        &copy.encode_at(sequence),
    );
}

/// A text copy of `byte`, for the history row `index`.
fn text_copy(byte: u8, index: u64) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First {
            history_index: index,
        },
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

#[test]
fn the_deletion_of_a_conversation_deletes_a_queued_row_that_is_not_its_name_with_no_record() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    let honest = text_copy(1, 0);
    plant(
        &profile.database,
        &queued_name(&device, 0, CopyKind::Message(Round::First), honest.id()),
        &honest.encode_at(0),
    );
    // The value of the second name is the copy of another id.
    let other = text_copy(3, 1);
    plant(
        &profile.database,
        &queued_name(&device, 1, CopyKind::Control, &id(2)),
        &other.encode_at(1),
    );

    profile
        .database
        .transaction(|transaction| {
            drop_history_gone_in(transaction, &OutboxSettings::default(), &account(), NOW)
        })
        .unwrap();

    assert_eq!(
        profile.database.names_with_prefix("outbox.q.v1.").unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        profile.database.names_with_prefix("outbox.t.v1.").unwrap(),
        [terminal_name(&device, honest.id())],
        "the canonical copy ends as dropped; the row that is not its name leaves no record"
    );
    assert_eq!(
        delivery_state(&profile.database, &device, honest.id()).unwrap(),
        Some(DeliveryState::Dropped(DropReason::HistoryGone))
    );
}

#[test]
fn the_largest_sequence_refuses_the_next_copy_with_a_rollback_and_heals_when_it_ends() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    plant_copy(&profile.database, &device, u64::MAX, 1);
    let next = QueuedCopy::new(
        id(2),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        SealedBlob::for_tests(&[1]),
    )
    .unwrap();

    let refused: Result<(), StoreError> = profile.database.transaction(|transaction| {
        transaction.put_if_absent("beside.the.copy", b"seal")?;
        enqueue_in(
            transaction,
            &OutboxSettings::default(),
            &device,
            &next,
            Admission::Control,
        )
    });

    assert_eq!(
        refused,
        Err(StoreError::Outbox(OutboxError::SequenceExhausted))
    );
    assert_eq!(profile.database.get("beside.the.copy").unwrap(), None);
    assert_eq!(queued_rows(&profile.database), 1);
    // The address takes copies again from 0 once the planted copy has ended.
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &OutboxSettings::default(),
                &device,
                &id(1),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    enqueue(&profile.database, &device, 2);
    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy;
    assert_eq!(head.unwrap().sequence(), 0);
}

#[test]
fn the_sequence_one_below_the_largest_is_still_taken_and_the_one_after_is_refused() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    plant_copy(&profile.database, &device, u64::MAX - 1, 1);
    enqueue(&profile.database, &device, 2);

    let refused = profile.database.transaction(|transaction| {
        let third = QueuedCopy::new(
            id(3),
            NOW,
            Route::Mailbox { network: vec![1] },
            Attempt::Control,
            SealedBlob::for_tests(&[1]),
        )
        .unwrap();
        enqueue_in(
            transaction,
            &OutboxSettings::default(),
            &device,
            &third,
            Admission::Control,
        )
    });
    assert_eq!(
        refused,
        Err(StoreError::Outbox(OutboxError::SequenceExhausted))
    );
    // The copy that was queued took the largest sequence, and goes second.
    profile
        .database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &OutboxSettings::default(),
                &device,
                &id(1),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    let head = head_of_line(&profile.database, &device, |_| false)
        .unwrap()
        .copy;
    assert_eq!(head.unwrap().sequence(), u64::MAX);
}

#[test]
fn the_database_reader_sums_the_stored_lengths_of_the_queued_range_only() {
    let profile = Profile::new();
    plant(&profile.database, "outbox.q.v1.a", &[0; 5]);
    plant(&profile.database, "outbox.q.v1.b", &[0; 7]);
    plant(&profile.database, "outbox.t.v1.a", &[0; 100]);
    let range = NameRange::all_queued();

    let sum = RawRecords::sum_value_lengths(&profile.database, &range.first, &range.end);

    assert_eq!(sum, Ok(12));
}
