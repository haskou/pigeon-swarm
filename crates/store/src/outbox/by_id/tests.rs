// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only a unit test can plant under the names that the by-id read
//! scans: a queued value that is not the copy of its name, an awaiting or a
//! finished record that is not canonical is an error (for the awaiting record
//! also in every other read and in the acknowledgement), a name that is not
//! canonical is no copy.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_crypto::mothers;

use super::*;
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
