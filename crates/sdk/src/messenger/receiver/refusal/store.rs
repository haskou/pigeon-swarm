// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every `StoreError` a receive can end with (the rule is in the
//! module documentation of [`super`]).
//!
//! Permanent are the refusals of the contact rules that the blob (or the
//! contact it names) decides: a stored or offered record of that one sender
//! that never opens, a revoked-keys list that is full, a version that is not
//! newer, a pin that changed, a prekey id outside its range, a session record
//! that cannot be written for this blob. Everything else is local: a database or
//! I/O fault, the protection of the file, malformed own records, a lost
//! compare-and-swap (which the profile already turns into `Contended`), and
//! every variant the receive path cannot reach.

use pigeon_store::error::StoreError;

use super::Refusal;

/// The class of `error`.
pub(super) fn of_store_error(error: StoreError) -> Refusal {
    match error {
        StoreError::ContactMalformed
        | StoreError::ContactRevokedKeysFull
        | StoreError::ContactNotNewer
        | StoreError::ContactPinChanged
        | StoreError::PrekeyIdOutOfRange
        | StoreError::SessionRecordNotWritten => Refusal::Permanent,
        StoreError::ReservedRecordName
        | StoreError::NoProfile
        | StoreError::AlreadyExists
        | StoreError::KeyFileMalformed
        | StoreError::KeyFileVersionBelowFloor
        | StoreError::KeyFileVersionUnknown
        | StoreError::LocatorUnusable
        | StoreError::KindMismatch
        | StoreError::UnlockTokenMismatch
        | StoreError::T1LocatorNeedsAnAttempt
        | StoreError::AttemptListFull
        | StoreError::AttemptListMalformed
        | StoreError::AttemptAlreadyListed
        | StoreError::AttemptNotListed
        | StoreError::WrapOfAnotherKeyFile
        | StoreError::KeyStoreNotReady
        | StoreError::LockOfAnotherDatabase
        | StoreError::DeviceStateMalformed
        | StoreError::DeviceStateVanished
        | StoreError::DeviceStateMismatch
        | StoreError::AccountMismatch
        | StoreError::AccountRecordMalformed
        | StoreError::PrekeyIdsMalformed
        | StoreError::PrivatePrekeysDoNotOpen
        | StoreError::PrivatePrekeysAlreadyHeld
        | StoreError::PrivatePrekeysChanged
        | StoreError::PrivatePrekeysNotForThisDevice
        | StoreError::HeldPrekeysOverCap
        | StoreError::ContactChanged
        | StoreError::SessionRecordChanged
        | StoreError::OwnRecordsMalformed
        | StoreError::OwnRecordsNotNewer
        | StoreError::OwnRecordsChanged
        | StoreError::OfferedKeysMalformed
        | StoreError::OfferedKeysFull
        | StoreError::OfferedKeysChanged
        | StoreError::OwnMailboxMalformed
        | StoreError::OwnMailboxAlreadyExists
        | StoreError::OwnMailboxChanged
        | StoreError::OwnMailboxNotStored
        | StoreError::OwnMailboxWriteKeyNotNew
        | StoreError::OwnMailboxVersionExhausted
        | StoreError::MailboxKeyDoesNotOpen
        | StoreError::ReceivedGrantMalformed
        | StoreError::SenderAddressInvalid
        | StoreError::ReceivedGrantMailboxChanged
        | StoreError::ReceivedGrantConflict
        | StoreError::ReceivedGrantChanged
        | StoreError::CorrespondentMalformed
        | StoreError::TrustMalformed
        | StoreError::TrustChanged
        | StoreError::SeenBaseKeyMalformed
        | StoreError::SeenBaseKeyStored
        | StoreError::NodePeerIdInvalid
        | StoreError::BatchSequenceMalformed
        | StoreError::BatchSequenceNotHigher
        | StoreError::BatchSequenceChanged
        | StoreError::Protection(_)
        | StoreError::Crypto(_)
        | StoreError::WrongDatabaseKey
        | StoreError::NotSqlcipher
        | StoreError::PolicyNotApplied(_)
        | StoreError::DatabaseFile
        | StoreError::ObservedSetMalformed
        | StoreError::OwnDeviceNoticesMalformed
        | StoreError::ObservedSetChanged
        | StoreError::OwnDeviceNoticesChanged
        | StoreError::OwnDeviceNoticesFull
        | StoreError::OwnRecordsUnobserved
        | StoreError::RotationMarkMalformed
        | StoreError::RotationMarkChanged
        | StoreError::RotationMarkFull
        | StoreError::NoticeChangeUnknown
        | StoreError::NoticeChangeAnswered
        | StoreError::ContactDeviceNoticesMalformed
        | StoreError::ContactDeviceNoticesFull
        | StoreError::ContactDeviceNoticesChanged
        | StoreError::Sqlite(_)
        | StoreError::SqliteDriver
        | StoreError::InvalidPath
        | StoreError::Io(_) => Refusal::Retryable,
    }
}
