// SPDX-License-Identifier: AGPL-3.0-only
//! What an account still holds, read from the rows: the queued copies and the kept texts for each
//! address, the copies awaiting their acknowledgement with their sent and due time, and nothing of a
//! finished copy, another account or a row that is not canonical.

use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, Trigger};
use pigeon_core::outbox::timing::AckWait;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;
use pigeon_crypto::session::record::SessionRecordAddress;

use super::{AccountLeft, AddressCopies, AwaitingCopyRow, left_of_account};
use crate::database::{Database, RawRecords};
use crate::outbox::test_support::{Profile, account, address_of, id};
use crate::outbox::{
    PendingCopy, QueuedCopy, Route, SealedBlob, enqueue_in, finish_in, keep_pending_in,
};

const NOW: u64 = 1_800_000_000;

fn queued_copy(byte: u8, attempt: Attempt) -> QueuedCopy {
    QueuedCopy::new(
        id(byte),
        NOW,
        Route::Mailbox { network: vec![1] },
        attempt,
        SealedBlob::for_tests(&[1, 2, 3]),
    )
    .unwrap()
}

/// A text copy `byte` queued for `address`, not taken.
fn queue(database: &Database, address: &SessionRecordAddress, byte: u8) {
    let copy = queued_copy(byte, Attempt::First { history_index: 3 });
    database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &copy,
                Admission::Message,
            )
        })
        .unwrap();
}

/// A text copy `byte` queued for `address` and taken by a node at `taken_at`: it awaits its
/// acknowledgement.
fn take(database: &Database, address: &SessionRecordAddress, byte: u8, taken_at: u64) {
    queue(database, address, byte);
    end(database, address, byte, taken_at);
}

/// Has a node take the queued copy `byte` of `address` at `at`.
fn end(database: &Database, address: &SessionRecordAddress, byte: u8, at: u64) {
    database
        .transaction(|transaction| {
            finish_in(
                transaction,
                &OutboxSettings::default(),
                address,
                &id(byte),
                Trigger::NodeAccepted,
                at,
            )
        })
        .unwrap();
}

/// A text kept for `address` until its keys arrive.
fn keep(database: &Database, address: &SessionRecordAddress, byte: u8) {
    let copy = PendingCopy::new(id(byte), NOW, 4, vec![1]).unwrap();
    database
        .transaction(|transaction| {
            keep_pending_in(
                transaction,
                &OutboxSettings::default(),
                &[(address.clone(), copy)],
            )
        })
        .unwrap();
}

fn copies(address: &SessionRecordAddress, copies: usize) -> AddressCopies {
    AddressCopies {
        address: address.as_str().to_owned(),
        copies,
    }
}

/// An account of another seed, with a device address of its own.
fn stranger() -> (AccountId, SessionRecordAddress) {
    const OTHER_SEED: &[u8] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba01";
    let device =
        crate::test_fixture::remote_device(OTHER_SEED, 1, mothers::device_auth_public_key());
    (
        *device.account_id(),
        SessionRecordAddress::of(&device).unwrap(),
    )
}

#[test]
fn an_account_with_nothing_in_the_outbox_has_nothing_left() {
    let profile = Profile::new();

    let left = left_of_account(&profile.database, &account()).unwrap();

    assert_eq!(
        left,
        AccountLeft {
            to_send: Vec::new(),
            awaiting: Vec::new()
        }
    );
}

#[test]
fn the_queued_copies_and_the_kept_texts_of_each_address_are_counted_together() {
    let profile = Profile::new();
    let first = address_of(1, mothers::device_auth_public_key());
    let second = address_of(2, mothers::device_auth_public_key());
    queue(&profile.database, &first, 1);
    queue(&profile.database, &first, 2);
    keep(&profile.database, &first, 3);
    queue(&profile.database, &second, 4);
    keep(&profile.database, &second, 5);
    keep(&profile.database, &second, 6);

    let left = left_of_account(&profile.database, &account()).unwrap();

    // The addresses come in the order of their row names, which the device keys decide.
    let mut expected = [copies(&first, 3), copies(&second, 3)];
    expected.sort_by(|a, b| a.address.cmp(&b.address));
    assert_eq!(left.to_send, expected);
    assert_eq!(left.awaiting, Vec::<AwaitingCopyRow>::new());
}

#[test]
fn a_kept_text_alone_makes_its_address_hold_a_copy_to_send() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    keep(&profile.database, &device, 1);

    let left = left_of_account(&profile.database, &account()).unwrap();

    assert_eq!(left.to_send, [copies(&device, 1)]);
}

#[test]
fn a_copy_a_node_took_is_awaiting_with_its_sent_and_due_time_and_is_no_copy_to_send() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    take(&profile.database, &device, 1, NOW + 7);
    take(&profile.database, &device, 2, NOW + 9);

    let left = left_of_account(&profile.database, &account()).unwrap();

    assert_eq!(left.to_send, Vec::<AddressCopies>::new());
    let waits: Vec<AckWait> = left.awaiting.iter().map(|row| row.wait).collect();
    assert_eq!(
        waits,
        [7, 9].map(|after| AckWait {
            sent_at: NOW + after,
            due_at: NOW + after + 72 * 3600,
        })
    );
    assert!(
        left.awaiting
            .iter()
            .all(|row| row.address == device.as_str())
    );
}

#[test]
fn a_copy_that_ended_is_left_in_neither_list() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    let control = queued_copy(9, Attempt::Control);
    profile
        .database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &OutboxSettings::default(),
                &device,
                &control,
                Admission::Control,
            )?;
            finish_in(
                transaction,
                &OutboxSettings::default(),
                &device,
                &id(9),
                Trigger::NodeAccepted,
                NOW + 1,
            )
        })
        .unwrap();

    let left = left_of_account(&profile.database, &account()).unwrap();

    assert_eq!((left.to_send.len(), left.awaiting.len()), (0, 0));
}

#[test]
fn the_rows_of_another_account_are_not_counted() {
    let profile = Profile::new();
    let mine = address_of(1, mothers::device_auth_public_key());
    let (other_account, other) = stranger();
    queue(&profile.database, &mine, 1);
    queue(&profile.database, &other, 2);
    keep(&profile.database, &other, 3);
    take(&profile.database, &other, 4, NOW + 1);

    let mine_left = left_of_account(&profile.database, &account()).unwrap();
    let other_left = left_of_account(&profile.database, &other_account).unwrap();

    assert_eq!(mine_left.to_send, [copies(&mine, 1)]);
    assert_eq!(mine_left.awaiting, Vec::<AwaitingCopyRow>::new());
    assert_eq!(other_left.to_send, [copies(&other, 2)]);
    assert_eq!(other_left.awaiting.len(), 1);
}

#[test]
fn a_row_that_is_not_canonical_counts_for_nothing_and_is_left_where_it_is() {
    let profile = Profile::new();
    let device = address_of(1, mothers::device_auth_public_key());
    queue(&profile.database, &device, 1);
    take(&profile.database, &device, 2, NOW + 1);
    for name in [
        format!(
            "outbox.q.v1.{}.0000000000000007.c.not-an-id",
            device.as_str()
        ),
        format!(
            "outbox.p.v1.{}.not-a-sequence.{}",
            device.as_str(),
            "0".repeat(32)
        ),
        format!("outbox.s.v1.{}.not-an-id", device.as_str()),
    ] {
        RawRecords::put(&profile.database, &name, b"junk").unwrap();
    }
    let rows = |database: &Database| {
        ["outbox.q.", "outbox.p.", "outbox.s."]
            .map(|prefix| database.names_with_prefix(prefix).unwrap().len())
    };
    let before = rows(&profile.database);

    let left = left_of_account(&profile.database, &account()).unwrap();

    assert_eq!(left.to_send, [copies(&device, 1)]);
    assert_eq!(left.awaiting.len(), 1);
    assert_eq!(rows(&profile.database), before, "the read deletes nothing");
}
