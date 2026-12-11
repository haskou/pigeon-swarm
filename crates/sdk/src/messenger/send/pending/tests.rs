// SPDX-License-Identifier: AGPL-3.0-only
//! Which failures of a send may keep its text: the closed list of the wire's failures, no other.

use std::collections::HashSet;

use pigeon_core::outbox::{MessageId, pending::HistoryRow};
use pigeon_crypto::error::{DirectoryError, RecordError};
use pigeon_store::outbox::PendingCopy;

use super::{history_row_of, keepable, written_among};
use crate::{
    error::{PeerBundleCause, RecordCause, SdkError, TransportError},
    messenger::OutboxCap,
    profile::HistoryWriteError,
};

#[test]
fn only_a_failure_of_the_wire_or_an_unconfirmed_record_may_keep_a_text() {
    let kept = [
        SdkError::Transport(TransportError::TimedOut),
        SdkError::SessionNotConfirmed,
    ];

    for error in &kept {
        assert!(keepable(error), "{error:?}");
    }
}

#[test]
fn a_failure_that_says_the_text_can_never_go_keeps_nothing() {
    let never = [
        SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)),
        SdkError::PeerBundle(PeerBundleCause(DirectoryError::DeviceNotActive)),
        SdkError::VerifiedIdentityChanged,
        SdkError::OutboxFull(OutboxCap::Device),
        SdkError::HistoryWrite(HistoryWriteError::ConversationFull),
        SdkError::HistoryWrite(HistoryWriteError::ProfileFull),
        SdkError::OwnDeviceRemoved,
        SdkError::ClockUnusable,
        SdkError::ReceiverOfAnotherProfile,
        SdkError::OwnListAsContactList,
        SdkError::OwnRecordsNotPublished,
        SdkError::NoNodeAddress,
        SdkError::CopyExpired,
    ];

    for error in &never {
        assert!(!keepable(error), "{error:?}");
    }
}

fn kept_at(history_index: u64) -> PendingCopy {
    PendingCopy::new(
        MessageId::from_bytes([7; 16]),
        1_800_000_000,
        history_index,
        vec![1],
    )
    .unwrap()
}

#[test]
fn a_kept_text_whose_index_is_in_the_written_set_is_written_at_its_enqueue_time() {
    let written = HashSet::from([4, 9]);

    assert_eq!(
        history_row_of(&written, &kept_at(9)),
        HistoryRow::Written {
            written_at: 1_800_000_000
        }
    );
}

#[test]
fn a_kept_text_whose_index_is_missing_from_the_written_set_is_gone() {
    let written = HashSet::from([4, 9]);

    assert_eq!(history_row_of(&written, &kept_at(5)), HistoryRow::Gone);
    assert_eq!(
        history_row_of(&HashSet::new(), &kept_at(4)),
        HistoryRow::Gone
    );
}

#[test]
fn each_index_of_the_kept_texts_is_asked_once_and_only_the_written_ones_are_kept() {
    let mut asked = Vec::new();

    let written = written_among([4, 9, 4, 5, 9, 4].into_iter(), |index| {
        asked.push(index);
        Ok(index != 5)
    })
    .unwrap();

    assert_eq!(asked, [4, 9, 5], "one read for each distinct index");
    assert_eq!(written, HashSet::from([4, 9]));
}

#[test]
fn a_failed_read_of_a_kept_text_is_the_error_of_the_pass() {
    let written = written_among([4].into_iter(), |_| Err(SdkError::ClockUnusable));

    assert!(matches!(written, Err(SdkError::ClockUnusable)));
}
