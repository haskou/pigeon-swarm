// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only a unit test can plant under the names that the by-id read
//! scans: a queued value that is not the copy of its name, an awaiting or a
//! finished record that is not canonical is an error (for the awaiting record
//! also in every other read and in the acknowledgement), a name that is not
//! canonical is no copy.

use std::sync::{Arc, Mutex};

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, CopyKind, FailureReason, Round, Trigger};
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::*;
use crate::database::Tables;
use crate::database::conformance::recording::Recording;
use crate::database::conformance::{MemoryStore, Planting};
use crate::error::OutboxError;
use crate::outbox::names::{awaiting_name, pending_name, queued_name, terminal_name};
use crate::outbox::test_support::{Profile, address_of, id};
use crate::outbox::{
    PendingCopy, QueuedCopy, Route, acknowledge_in, awaiting_record, delivery_state, enqueue_in,
    finish_in, keep_pending_in,
};

const NOW: u64 = 1_800_000_000;

fn finished_sent(profile: &Profile, byte: u8) -> String {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        vec![1, 2, 3],
    )
    .unwrap();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, &address, &copy, Admission::Control)?;
            finish_in(
                transaction,
                &settings,
                &address,
                &id(byte),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    terminal_name(&address, &id(byte))
}

#[test]
fn a_finished_record_that_is_not_the_canonical_one_of_its_name_is_an_error() {
    let profile = Profile::new();
    let name = finished_sent(&profile, 7);
    let sent = RawRecords::get(&profile.database, &name)
        .unwrap()
        .unwrap()
        .to_vec();
    let mut trailing = sent.clone();
    trailing.push(0);
    let mut other_id = sent;
    other_id[1] ^= 0xFF;
    for (what, value) in [
        ("a trailing byte", trailing),
        ("the id of another copy", other_id),
        ("an empty value", Vec::new()),
    ] {
        RawRecords::put(&profile.database, &name, &value).unwrap();
        assert!(
            matches!(
                state_of_copy(&profile.database, &id(7)),
                Err(StoreError::Outbox(OutboxError::RecordMalformed))
            ),
            "{what}"
        );
    }
}

#[test]
fn a_name_that_is_not_canonical_names_no_copy() {
    let profile = Profile::new();
    let name = finished_sent(&profile, 7);
    let value = RawRecords::get(&profile.database, &name).unwrap().unwrap();
    let (stem, _) = name.rsplit_once('.').unwrap();
    let (address_stem, _) = stem.rsplit_once('.').unwrap();
    RawRecords::delete(&profile.database, &name).unwrap();
    let address = address_of(1, mothers::device_auth_public_key());
    let queued = queued_name(&address, 0, &id(8));
    for planted in [
        format!("{address_stem}.05.{}", "07".repeat(16)),
        format!("{stem}.{}", "07".repeat(15)),
        format!("outbox.t.v1.short.{}", "07".repeat(16)),
    ] {
        RawRecords::put(&profile.database, &planted, &value).unwrap();
    }
    RawRecords::put(&profile.database, &format!("{queued}.x"), &value).unwrap();

    for byte in [7, 8] {
        assert_eq!(state_of_copy(&profile.database, &id(byte)).unwrap(), None);
    }
}

fn malformed<T>(read: &Result<T, StoreError>) -> bool {
    matches!(read, Err(StoreError::Outbox(OutboxError::RecordMalformed)))
}

#[test]
fn an_awaiting_record_that_is_not_the_canonical_one_of_its_name_is_an_error_in_every_read() {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let text = QueuedCopy::new(
        id(9),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First { history_index: 4 },
        vec![1, 2, 3],
    )
    .unwrap();
    let profile = Profile::new();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, &address, &text, Admission::Message)?;
            finish_in(
                transaction,
                &settings,
                &address,
                &id(9),
                Trigger::NodeAccepted,
                NOW,
            )
        })
        .unwrap();
    let name = awaiting_name(&address, &id(9));
    let good = RawRecords::get(&profile.database, &name)
        .unwrap()
        .unwrap()
        .to_vec();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut other_id = good.clone();
    other_id[1] ^= 0xFF;
    let mut control = good;
    control[1 + 16] = 0x00;
    control[1 + 16 + 1 + 1 + 8..].fill(0);

    for (what, value) in [
        ("a trailing byte", trailing),
        ("the id of another copy", other_id),
        ("a control attempt", control),
    ] {
        RawRecords::put(&profile.database, &name, &value).unwrap();
        let acknowledged = profile.database.transaction(|transaction| {
            acknowledge_in(transaction, &settings, &address, &id(9), NOW + 1)
        });

        assert!(
            malformed(&awaiting_record(&profile.database, &address, &id(9))),
            "{what}"
        );
        assert!(
            malformed(&delivery_state(&profile.database, &address, &id(9))),
            "{what}"
        );
        assert!(
            malformed(&state_of_copy(&profile.database, &id(9))),
            "{what}"
        );
        assert!(malformed(&acknowledged), "{what}");
    }
}

#[test]
fn a_queued_value_that_is_not_the_copy_of_its_name_is_an_error() {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let copy = QueuedCopy::new(
        id(6),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        vec![1, 2, 3],
    )
    .unwrap();
    let profile = Profile::new();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, &address, &copy, Admission::Control)
        })
        .unwrap();
    let name = queued_name(&address, 0, &id(6));
    let good = RawRecords::get(&profile.database, &name)
        .unwrap()
        .unwrap()
        .to_vec();
    assert_eq!(
        state_of_copy(&profile.database, &id(6)).unwrap(),
        Some(pigeon_core::outbox::state::DeliveryState::Queued(
            pigeon_core::outbox::state::CopyKind::Control
        )),
        "the control: the copy of its name reads"
    );
    let mut other_sequence = good.clone();
    other_sequence[1 + 16 + 7] = 9;
    let mut other_id = good;
    other_id[1] ^= 0xFF;

    for (what, value) in [
        ("a sequence that differs from the name", other_sequence),
        ("the id of another copy", other_id),
    ] {
        RawRecords::put(&profile.database, &name, &value).unwrap();
        assert!(
            malformed(&state_of_copy(&profile.database, &id(6))),
            "{what}"
        );
    }
}

#[test]
fn a_pending_value_that_is_not_the_text_of_its_name_is_an_error() {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let text = PendingCopy::new(id(6), NOW, 0, vec![1]).unwrap();
    let profile = Profile::new();
    profile
        .database
        .transaction(|transaction| {
            keep_pending_in(transaction, &settings, &[(address.clone(), text)])
        })
        .unwrap();
    let name = pending_name(&address, 0, &id(6));
    let good = RawRecords::get(&profile.database, &name)
        .unwrap()
        .unwrap()
        .to_vec();
    assert_eq!(
        state_of_copy(&profile.database, &id(6)).unwrap(),
        Some(pigeon_core::outbox::state::DeliveryState::Pending),
        "the control: the text of its name reads"
    );
    let mut other_sequence = good.clone();
    other_sequence[1 + 16 + 7] = 9;
    let mut other_id = good;
    other_id[1] ^= 0xFF;

    for (what, value) in [
        ("a sequence that differs from the name", other_sequence),
        ("the id of another text", other_id),
    ] {
        RawRecords::put(&profile.database, &name, &value).unwrap();
        assert!(
            malformed(&state_of_copy(&profile.database, &id(6))),
            "{what}"
        );
    }
}

/// The writes of the batch fixture: a copy of `id` for `address` under
/// `admission`, then `trigger` on it when one is given, in one transaction.
fn queue_then(
    profile: &Profile,
    address: &SessionRecordAddress,
    copy: &QueuedCopy,
    admission: Admission,
    trigger: Option<Trigger>,
) {
    let settings = OutboxSettings::default();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, address, copy, admission)?;
            match trigger {
                Some(trigger) => {
                    finish_in(transaction, &settings, address, copy.id(), trigger, NOW)
                }
                None => Ok(()),
            }
        })
        .unwrap();
}

fn control(byte: u8) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::Control,
        vec![1, 2, 3],
    )
    .unwrap()
}

fn text(byte: u8) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First {
            history_index: u64::from(byte),
        },
        vec![1, 2, 3],
    )
    .unwrap()
}

fn keep(profile: &Profile, address: &SessionRecordAddress, byte: u8) {
    let settings = OutboxSettings::default();
    let pending = PendingCopy::new(id(byte), NOW, u64::from(byte), vec![1]).unwrap();
    profile
        .database
        .transaction(|transaction| {
            keep_pending_in(transaction, &settings, &[(address.clone(), pending)])
        })
        .unwrap();
}

/// The value under `name` with the first byte of its message id flipped: a
/// record that is not the canonical one of its name.
fn plant_other_id(profile: &Profile, name: &str) {
    let mut value = RawRecords::get(&profile.database, name)
        .unwrap()
        .unwrap()
        .to_vec();
    value[1] ^= 0xFF;
    RawRecords::put(&profile.database, name, &value).unwrap();
}

/// The rows of the batch test: ids 1 to 7 one in each state, ids 10 to 13 a
/// malformed record of each family, a planted name that is not canonical for
/// id 14, id 15 queued and finished and id 16 pending and queued (at two
/// devices).
fn every_family() -> Profile {
    let profile = Profile::new();
    let first = address_of(1, mothers::device_auth_public_key());
    let second = address_of(2, mothers::device_auth_public_key());
    keep(&profile, &first, 1);
    queue_then(&profile, &first, &control(2), Admission::Control, None);
    queue_then(&profile, &first, &text(3), Admission::Message, None);
    queue_then(
        &profile,
        &second,
        &text(4),
        Admission::Message,
        Some(Trigger::NodeAccepted),
    );
    queue_then(
        &profile,
        &second,
        &control(5),
        Admission::Control,
        Some(Trigger::NodeAccepted),
    );
    queue_then(
        &profile,
        &second,
        &text(6),
        Admission::Message,
        Some(Trigger::NodeAccepted),
    );
    let settings = OutboxSettings::default();
    profile
        .database
        .transaction(|transaction| acknowledge_in(transaction, &settings, &second, &id(6), NOW))
        .unwrap();
    queue_then(
        &profile,
        &second,
        &control(7),
        Admission::Control,
        Some(Trigger::AgeLimit),
    );
    keep(&profile, &first, 10);
    plant_other_id(&profile, &pending_name(&first, 1, &id(10)));
    queue_then(&profile, &first, &control(11), Admission::Control, None);
    plant_other_id(&profile, &queued_name(&first, 2, &id(11)));
    queue_then(
        &profile,
        &second,
        &text(12),
        Admission::Message,
        Some(Trigger::NodeAccepted),
    );
    plant_other_id(&profile, &awaiting_name(&second, &id(12)));
    queue_then(
        &profile,
        &second,
        &control(13),
        Admission::Control,
        Some(Trigger::NodeAccepted),
    );
    plant_other_id(&profile, &terminal_name(&second, &id(13)));
    let sent = RawRecords::get(&profile.database, &terminal_name(&second, &id(5)))
        .unwrap()
        .unwrap();
    RawRecords::put(
        &profile.database,
        &format!("outbox.t.v1.short.{}", "0e".repeat(16)),
        &sent,
    )
    .unwrap();
    queue_then(
        &profile,
        &second,
        &control(15),
        Admission::Control,
        Some(Trigger::NodeAccepted),
    );
    queue_then(&profile, &first, &control(15), Admission::Control, None);
    keep(&profile, &first, 16);
    queue_then(&profile, &second, &control(16), Admission::Control, None);
    profile
}

/// The batched read of the delivery states of a page gives, for every id in the
/// order asked, what `state_of_copy` gives for it alone: each family (a pending
/// text, a queued control copy and text, a copy awaiting its acknowledgement,
/// finished records sent, acknowledged and expired), an id no copy has, an id
/// asked twice, an id held by two families (the first family of the order wins:
/// pending, queued, awaiting, finished), a planted name that is not canonical,
/// and a malformed record of each family, whose error is the answer for that id
/// alone.
#[test]
fn the_batched_read_gives_the_state_of_copy_of_every_id() {
    let profile = every_family();
    let ids: Vec<MessageId> = [7, 1, 2, 3, 4, 5, 6, 30, 2, 10, 11, 12, 13, 14, 15, 16]
        .into_iter()
        .map(id)
        .collect();
    let one_by_one: Vec<Result<Option<DeliveryState>, StoreError>> = ids
        .iter()
        .map(|id| state_of_copy(&profile.database, id))
        .collect();
    assert_eq!(
        one_by_one[..8],
        [
            Ok(Some(DeliveryState::Failed(FailureReason::Expired))),
            Ok(Some(DeliveryState::Pending)),
            Ok(Some(DeliveryState::Queued(CopyKind::Control))),
            Ok(Some(DeliveryState::Queued(CopyKind::Message(Round::First)))),
            Ok(Some(DeliveryState::AwaitingAck(Round::First))),
            Ok(Some(DeliveryState::Sent)),
            Ok(Some(DeliveryState::Acknowledged)),
            Ok(None),
        ],
        "the control: each family reads alone"
    );
    assert!(
        one_by_one[9..13].iter().all(malformed),
        "the control: a malformed record of each family is an error alone"
    );
    assert_eq!(
        one_by_one[8],
        Ok(Some(DeliveryState::Queued(CopyKind::Control))),
        "the control: an id asked twice has its state twice"
    );
    assert_eq!(
        one_by_one[13],
        Ok(None),
        "the control: a planted name that is not canonical names no copy"
    );
    assert_eq!(
        one_by_one[14],
        Ok(Some(DeliveryState::Queued(CopyKind::Control))),
        "the control: queued before finished"
    );
    assert_eq!(
        one_by_one[15],
        Ok(Some(DeliveryState::Pending)),
        "the control: pending before queued"
    );

    assert_eq!(states_of_copies(&profile.database, &ids), Ok(one_by_one));
}

/// A page reads the names of each family once, whatever its width, and the value of a copy
/// only when its id is asked and found: 50 ids cost four walks and the reads of the copies
/// they find, never one walk of the families for each id.
#[test]
fn a_page_of_ids_walks_each_family_once() {
    let (_, key, _) = crate::test_fixture::real_keys("batch walks unit test password");
    let store = MemoryStore::new();
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
    let backend = Recording {
        inner: store.handle(Tables::Create).unwrap(),
        log: Arc::clone(&log),
    };
    let database = Database::with_backend(Box::new(backend), &key, Tables::Create).unwrap();
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = OutboxSettings::default();
    for byte in [1, 2] {
        database
            .transaction(|transaction| {
                enqueue_in(
                    transaction,
                    &settings,
                    &address,
                    &control(byte),
                    Admission::Control,
                )
            })
            .unwrap();
    }
    let ids: Vec<MessageId> = (1..=50).map(id).collect();
    log.lock().unwrap().clear();

    let states = states_of_copies(&database, &ids).unwrap();

    let calls = log.lock().unwrap().clone();
    assert_eq!(
        states
            .iter()
            .filter(|state| matches!(state, Ok(Some(_))))
            .count(),
        2
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| **call == "names_with_prefix")
            .count(),
        4,
        "one walk of each family: {calls:?}"
    );
    assert_eq!(
        calls.iter().filter(|call| **call == "read_row").count(),
        2,
        "the value of each found copy and no other: {calls:?}"
    );
}

/// A page is at most `MAX_PAGE_ROWS` messages: that many ids are answered, one more is refused
/// before any name is read.
#[test]
fn a_call_asks_for_at_most_a_page_of_ids() {
    let profile = Profile::new();
    let page: Vec<MessageId> = (0..100).map(id).collect();
    let too_many: Vec<MessageId> = (0..101).map(id).collect();

    let answered = states_of_copies(&profile.database, &page).unwrap();
    let refused = states_of_copies(&profile.database, &too_many);

    assert_eq!(answered.len(), 100);
    assert_eq!(refused, Err(StoreError::Outbox(OutboxError::TooManyIds)));
}
