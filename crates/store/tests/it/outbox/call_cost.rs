// SPDX-License-Identifier: AGPL-3.0-only
//! What a send and the delivery states of a history page read (ADR 0021 section
//! 2.6.2, "How the caps and the delivery states are read"): the names of the
//! outbox ranges, the stored length of each value, and for finished and awaiting copies the small
//! records of the accounts they are of; the delivery state of a queued or pending copy is read
//! from its name, so no value of a queued copy is read.
//!
//! The oracle is the page authentication of `SQLCipher`: one overflow page of a
//! large queued copy is changed on disk after the open, so a statement that
//! loads that value fails with [`StoreError::ContainerAuthentication`]. The
//! last step of each test reads the large copy and must fail, so the changed
//! page is one of its pages. The large copy sits in the middle of the queued
//! range and is written last, so a search on the primary key for a range the
//! tests read never compares a key with its row (that comparison loads the
//! whole row); only a walk across it, or a range end checked against it,
//! reaches it.

use pigeon_core::outbox::state::{Admission, CopyKind, DeliveryState, Round, Trigger};
use pigeon_core::outbox::{MessageId, attempt::Attempt};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;
use pigeon_sqlcipher::PAGE_SIZE;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::outbox::{
    QueuedCopy, Route, SealedBlob, check_room, enqueue_in, finish_in, head_of_line,
    keep_pending_in, state_of_copy, states_of_copies,
};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, address, copy, copy_of_len, enqueue, id, key, message_copy,
    pending_copy, settings,
};
use crate::shared::Profile;

/// Small queued copies per device on each side of the large copy.
const SMALL_PER_DEVICE: u8 = 40;

/// Copies awaiting their acknowledgement, finished records and pending texts
/// per far device.
const OTHER_PER_DEVICE: u8 = 10;

/// The index of the device of the large copy among the nine devices in name
/// order, and the two devices at the ends of the queued range, whose ranges are
/// far from it.
const LARGE: usize = 4;
const FIRST: usize = 0;
const LAST: usize = 8;

/// A profile whose queued range holds one large copy with a changed overflow
/// page.
struct LargeCopyProfile {
    profile: Profile,
    /// The nine devices in the order of their queued names.
    devices: Vec<SessionRecordAddress>,
    /// The queued rows the fixture wrote, the large copy included.
    queued: usize,
}

/// Nine devices of three accounts, in the order of their names in a range
/// (`<address>.`).
fn devices_in_name_order() -> Vec<SessionRecordAddress> {
    let mut devices: Vec<SessionRecordAddress> = [SEED_A, SEED_B, SEED_C]
        .into_iter()
        .flat_map(|seed| (1..=3).map(move |device| address(seed, device, key())))
        .collect();
    devices.sort_by_key(|device| format!("{}.", device.as_str()));
    devices
}

/// The number of pages of the file at `profile.path`.
fn pages(profile: &Profile) -> usize {
    usize::try_from(std::fs::metadata(&profile.path).unwrap().len()).unwrap() / PAGE_SIZE
}

/// The id of the large copy.
const fn large_id() -> MessageId {
    id(99, 0)
}

/// The id of the finished record `n` of far device `side` (0 or 1).
const fn finished_id(side: u8, n: u8) -> MessageId {
    id(40 + side, n)
}

/// The id of the copy `n` awaiting its acknowledgement at far device `side`.
const fn awaiting_id(side: u8, n: u8) -> MessageId {
    id(20 + side, n)
}

/// The id of the pending text `n` at far device `side`.
const fn pending_id(side: u8, n: u8) -> MessageId {
    id(60 + side, n)
}

/// The history index of the pending text `n` at far device `side`.
fn pending_index(side: u8, n: u8) -> u64 {
    1_000 + u64::from(side) * 100 + u64::from(n)
}

impl LargeCopyProfile {
    /// Small copies on both sides of the large one, copies awaiting their
    /// acknowledgement, finished records and pending texts at the two far
    /// devices, then the large copy, written last so no later write moves its
    /// row; then one byte of one of its overflow pages is changed on disk and a
    /// second handle commits, so the next statement of the profile's handle
    /// reads the pages from the file again.
    fn new() -> Self {
        let profile = Profile::new();
        let all = settings(|_| {});
        let devices = devices_in_name_order();
        let database = &profile.database;
        let mut queued = 0;
        database
            .transaction(|transaction| {
                for (index, device) in devices.iter().enumerate() {
                    if index == LARGE {
                        continue;
                    }
                    let high = u8::try_from(index).unwrap();
                    for low in 0..SMALL_PER_DEVICE {
                        let small = copy(id(high, low), NOW);
                        enqueue_in(transaction, &all, device, &small, Admission::Control)?;
                        queued += 1;
                    }
                }
                for (side, far) in [(0, FIRST), (1, LAST)] {
                    let device = &devices[far];
                    for n in 0..OTHER_PER_DEVICE {
                        let text = message_copy(awaiting_id(side, n), NOW, u64::from(n));
                        enqueue_in(transaction, &all, device, &text, Admission::Message)?;
                        finish_in(
                            transaction,
                            &all,
                            device,
                            text.id(),
                            Trigger::NodeAccepted,
                            NOW,
                        )?;
                        let control = copy(finished_id(side, n), NOW);
                        enqueue_in(transaction, &all, device, &control, Admission::Control)?;
                        finish_in(
                            transaction,
                            &all,
                            device,
                            control.id(),
                            Trigger::NodeAccepted,
                            NOW,
                        )?;
                        let pending =
                            pending_copy(pending_id(side, n), NOW, pending_index(side, n));
                        keep_pending_in(transaction, &all, &[(device.clone(), pending)])?;
                    }
                }
                Ok::<_, StoreError>(())
            })
            .unwrap();
        let before = pages(&profile);
        enqueue(
            database,
            &all,
            &devices[LARGE],
            &copy_of_len(large_id(), NOW, MAX_BLOB_BYTES),
        )
        .unwrap();
        queued += 1;
        let added = pages(&profile) - before;
        assert!(
            added >= 64,
            "the large copy added {added} pages, fewer than its overflow chain"
        );
        let writer = profile.second_handle();
        let mut bytes = std::fs::read(&profile.path).unwrap();
        let page = before + added / 2;
        bytes[page * PAGE_SIZE + 100] ^= 0x01;
        pigeon_test_support::files::write(&profile.path, &bytes).unwrap();
        writer
            .put("writer-row", b"a commit of another handle")
            .unwrap();
        Self {
            profile,
            devices,
            queued,
        }
    }

    fn database(&self) -> &Database {
        &self.profile.database
    }

    /// The last step of a test: the large copy itself is read and fails, so the
    /// changed page is one of its pages and every read before it did not load
    /// it.
    fn assert_the_large_copy_fails_its_page_check(&self) {
        assert_eq!(
            head_of_line(self.database(), &self.devices[LARGE], |_| false).err(),
            Some(StoreError::ContainerAuthentication),
            "the changed page belongs to the large copy"
        );
    }
}

/// The names of the queued range, and of the range of the device whose last
/// name comes right before the large copy, are read without its value: the walk
/// stops at the first name outside the range, never at a comparison of the
/// whole row with the range end.
#[test]
fn the_names_of_a_range_are_read_without_the_value_of_a_large_queued_copy() {
    let fixture = LargeCopyProfile::new();
    let database = fixture.database();

    assert_eq!(
        database
            .names_with_prefix("outbox.q.v1.")
            .map(|names| names.len()),
        Ok(fixture.queued),
        "the queued range"
    );
    let before_large = format!("outbox.q.v1.{}.", fixture.devices[LARGE - 1].as_str());
    assert_eq!(
        database
            .names_with_prefix(&before_large)
            .map(|names| names.len()),
        Ok(usize::from(SMALL_PER_DEVICE)),
        "the range of the device before the large copy"
    );
    fixture.assert_the_large_copy_fails_its_page_check();
}

/// The check before the seal of every admission, and the queueing of a control
/// copy, an acknowledgement copy, a text and a kept text in the transaction of
/// the seal (the counts and the byte sum of the caps), read no value of the
/// large copy.
#[test]
fn a_send_reads_no_value_of_another_queued_copy() {
    let fixture = LargeCopyProfile::new();
    let database = fixture.database();
    let all = settings(|_| {});
    let device = &fixture.devices[FIRST];

    for admission in [
        Admission::Control,
        Admission::Acknowledgement,
        Admission::Message,
        Admission::Kept,
        Admission::Continuation,
    ] {
        assert_eq!(
            check_room(database, &all, device, admission),
            Ok(()),
            "check_room of {admission:?}"
        );
    }
    let kept = QueuedCopy::new(
        pending_id(0, 0),
        NOW,
        Route::Mailbox { network: vec![1] },
        Attempt::First {
            history_index: pending_index(0, 0),
        },
        SealedBlob::for_tests(&[7, 8, 9]),
    )
    .unwrap();
    let sends = [
        (copy(id(70, 0), NOW), Admission::Control),
        (copy(id(70, 1), NOW), Admission::Acknowledgement),
        (message_copy(id(70, 2), NOW, 500), Admission::Message),
        (kept, Admission::Kept),
    ];
    for (send, admission) in &sends {
        assert_eq!(
            database.transaction(|transaction| enqueue_in(
                transaction,
                &all,
                device,
                send,
                *admission
            )),
            Ok(()),
            "enqueue_in of {admission:?}"
        );
    }
    fixture.assert_the_large_copy_fails_its_page_check();
}

/// The delivery states of a page, read in one batch and one by one, read no
/// value of a queued copy, the large copy asked for included: every family, and an id no copy
/// has.
#[test]
fn the_delivery_states_of_a_page_read_no_value_of_a_queued_copy_even_when_it_is_asked() {
    let fixture = LargeCopyProfile::new();
    let database = fixture.database();
    let mut page = Vec::new();
    for side in 0..2 {
        page.push((pending_id(side, 3), Some(DeliveryState::Pending)));
        page.push((
            awaiting_id(side, 3),
            Some(DeliveryState::AwaitingAck(Round::First)),
        ));
        page.push((finished_id(side, 3), Some(DeliveryState::Sent)));
    }
    page.push((id(0, 5), Some(DeliveryState::Queued(CopyKind::Control))));
    page.push((id(8, 5), Some(DeliveryState::Queued(CopyKind::Control))));
    page.push((large_id(), Some(DeliveryState::Queued(CopyKind::Control))));
    page.push((id(98, 0), None));
    let ids: Vec<MessageId> = page.iter().map(|(id, _)| *id).collect();
    let expected: Vec<Result<Option<DeliveryState>, StoreError>> =
        page.iter().map(|(_, state)| Ok(*state)).collect();

    assert_eq!(
        states_of_copies(database, &ids),
        Ok(expected.clone()),
        "batch"
    );
    let one_by_one: Vec<Result<Option<DeliveryState>, StoreError>> =
        ids.iter().map(|id| state_of_copy(database, id)).collect();
    assert_eq!(one_by_one, expected, "one by one");
    fixture.assert_the_large_copy_fails_its_page_check();
}
