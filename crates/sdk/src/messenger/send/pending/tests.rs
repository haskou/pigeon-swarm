// SPDX-License-Identifier: AGPL-3.0-only
//! Which failures of a send may keep its text: the closed list of the wire's failures, no other.

use pigeon_crypto::error::{DirectoryError, RecordError};

use super::keepable;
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
