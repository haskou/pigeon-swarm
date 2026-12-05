// SPDX-License-Identifier: AGPL-3.0-only
//! The rows only a unit test can plant under the names that the by-id read
//! scans: a finished record that is not canonical is an error, a name that is
//! not canonical is no copy.

use pigeon_core::outbox::state::Trigger;
use pigeon_crypto::mothers;

use super::*;
use crate::error::OutboxError;
use crate::outbox::names::{queued_name, terminal_name};
use crate::outbox::test_support::{Profile, address_of, id};
use crate::outbox::{QueuedCopy, Route, enqueue_in, finish_in};

const NOW: u64 = 1_800_000_000;

fn finished_sent(profile: &Profile, byte: u8) -> String {
    let address = address_of(1, mothers::device_auth_public_key());
    let settings = pigeon_core::outbox::settings::OutboxSettings::default();
    let copy = QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        vec![1, 2, 3],
    )
    .unwrap();
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(transaction, &settings, &address, &copy)?;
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
