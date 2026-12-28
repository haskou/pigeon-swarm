// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every `StoreError` a receive can end with (the rule is in the
//! module documentation of [`super`]).
//!
//! Permanent are the refusals of the contact rules that the blob (or the
//! contact it names) decides: a stored or offered record of that one sender
//! that never opens, a stored record of that one sender that does not read
//! back (a contact, a tombstone, or both present) and no contact for the
//! sender, which is the state of one account that no retry repairs, a
//! revoked-keys list that is full, a version that is not newer, a pin that
//! changed, a prekey id outside its range, a session record that cannot be
//! written for this blob, the head or list of that sender's message request that does not read
//! back. Kept for retry, such a blob would pin the read
//! window for good. Everything else is local: a database or
//! I/O fault, the protection of the file, malformed own records, a lost
//! compare-and-swap (which the profile already turns into `Contended`), and
//! every variant the receive path cannot reach: the chat history is written
//! after the open and never fails it, and the outbox is written by sends only.

use pigeon_core::history::charge::Scope;
use pigeon_store::error::{
    BatchSequenceError, ContactError, HistoryError, IdentityError, KeyFileError, MailboxError,
    MessageRequestError, OutboxError, OwnDeviceError, OwnRecordError, PrekeyError,
    ProfileFormatError, SeenMessageError, SessionError, StoreError,
};

use super::Refusal;

/// The class of `error`.
///
/// One match with one arm per variant of every family and no wildcard, so a
/// variant added to the store does not compile until it is classed.
#[expect(
    clippy::too_many_lines,
    reason = "one pattern per store error variant; a wildcard would class a new variant unseen"
)]
pub(super) fn of_store_error(error: StoreError) -> Refusal {
    match error {
        StoreError::Contact(
            ContactError::ContactMalformed
            | ContactError::ContactNotNewer
            | ContactError::ContactPinChanged
            | ContactError::ContactTombstoneMalformed
            | ContactError::ContactUnknown,
        )
        | StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange)
        | StoreError::Session(
            SessionError::SessionRecordNotWritten
            // The list of base keys of that one sender does not read back: no retry repairs it,
            // and a blob kept for it would pin the read window.
            | SessionError::BaseKeyListMalformed,
        )
        // The same for the head and the texts of the request of that one sender.
        | StoreError::MessageRequest(MessageRequestError::RequestMalformed) => Refusal::Permanent,
        StoreError::Session(
            SessionError::SessionRecordChanged
            | SessionError::SeenBaseKeyMalformed
            | SessionError::SeenBaseKeyStored
            | SessionError::BaseKeyListChanged
            | SessionError::BaseKeyOwnerChanged,
        )
        | StoreError::KeyFile(
            KeyFileError::NoProfile
            | KeyFileError::AlreadyExists
            | KeyFileError::KeyFileWithoutDatabase
            | KeyFileError::KeyFileMalformed
            | KeyFileError::KeyFileVersionBelowFloor
            | KeyFileError::KeyFileVersionUnknown
            | KeyFileError::LocatorUnusable
            | KeyFileError::KindMismatch
            | KeyFileError::UnlockTokenMismatch
            | KeyFileError::T1LocatorNeedsAnAttempt
            | KeyFileError::AttemptListFull
            | KeyFileError::AttemptListMalformed
            | KeyFileError::AttemptAlreadyListed
            | KeyFileError::AttemptNotListed
            | KeyFileError::WrapOfAnotherKeyFile
            | KeyFileError::KeyStoreNotReady
            | KeyFileError::LockOfAnotherDatabase
            | KeyFileError::InvalidPath,
        )
        | StoreError::Identity(
            IdentityError::DeviceStateMalformed
            | IdentityError::DeviceStateVanished
            | IdentityError::DeviceStateMismatch
            | IdentityError::AccountMismatch
            | IdentityError::AccountRecordMalformed,
        )
        | StoreError::Prekey(
            PrekeyError::PrekeyIdsMalformed
            | PrekeyError::PrivatePrekeysDoNotOpen
            | PrekeyError::PrivatePrekeysAlreadyHeld
            | PrekeyError::PrivatePrekeysChanged
            | PrekeyError::PrivatePrekeysNotForThisDevice
            | PrekeyError::HeldPrekeysOverCap,
        )
        | StoreError::Contact(
            ContactError::ContactChanged
            | ContactError::CorrespondentMalformed
            | ContactError::HeardFromMalformed
            | ContactError::TrustMalformed
            | ContactError::TrustChanged
            | ContactError::FanoutRecordMalformed
            | ContactError::FanoutChanged
            | ContactError::ContactDeviceNoticesMalformed
            | ContactError::ContactDeviceNoticesFull
            | ContactError::ContactDeviceNoticesChanged
            // Held profile rows are written and read by the profile calls, never by a blob.
            | ContactError::ContactProfileMalformed
            | ContactError::ContactProfileNotNewer
            | ContactError::ContactProfileChanged
            // Local names are written and read by the profile calls, never by a blob.
            | ContactError::LocalNameMalformed
            // Kept nodes are written by an add and read for a target, never by a blob.
            | ContactError::KeptNodesMalformed,
        )
        | StoreError::OwnRecord(
            OwnRecordError::OwnRecordsMalformed
            | OwnRecordError::OwnRecordsNotNewer
            | OwnRecordError::OwnRecordsChanged
            | OwnRecordError::OfferedKeysMalformed
            | OwnRecordError::OfferedKeysFull
            | OwnRecordError::OfferedKeysChanged
            | OwnRecordError::OwnRecordsUnobserved
            | OwnRecordError::OwnProfileMalformed
            | OwnRecordError::OwnProfileNotNewer
            | OwnRecordError::OwnProfileChanged,
        )
        | StoreError::Mailbox(
            MailboxError::OwnMailboxMalformed
            | MailboxError::AdmissionTokenMalformed
            | MailboxError::OwnMailboxAlreadyExists
            | MailboxError::OwnMailboxChanged
            | MailboxError::OwnMailboxNotStored
            | MailboxError::NetworkNotInUse
            | MailboxError::OwnMailboxWriteKeyNotNew
            | MailboxError::OwnMailboxVersionExhausted
            | MailboxError::MailboxKeyDoesNotOpen
            | MailboxError::ReceivedGrantMalformed
            | MailboxError::SenderAddressInvalid
            | MailboxError::ReceivedGrantMailboxChanged
            | MailboxError::ReceivedGrantConflict
            | MailboxError::ReceivedGrantChanged,
        )
        | StoreError::BatchSequence(
            BatchSequenceError::NodePeerIdInvalid
            | BatchSequenceError::BatchSequenceMalformed
            | BatchSequenceError::BatchSequenceNotHigher
            | BatchSequenceError::BatchSequenceChanged,
        )
        | StoreError::History(
            HistoryError::HistoryDamaged
            | HistoryError::HistoryMalformed
            | HistoryError::CursorOutOfRange
            | HistoryError::HistoryCounterOverflow
            // Unreachable on a receive: a history write never fails the open (a text at a bound
            // is handed out and its blob confirmed). Classed local for the exhaustive match.
            | HistoryError::HistoryFull(Scope::Conversation | Scope::Profile)
            | HistoryError::PageSizeOutOfRange
            | HistoryError::MessageUnknown,
        )
        | StoreError::Outbox(
            OutboxError::OutboxFull(_)
            | OutboxError::CopyInvalid
            | OutboxError::AddressInvalid
            | OutboxError::RecordMalformed
            | OutboxError::Transition(_)
            | OutboxError::NotAnEnding
            | OutboxError::TooManyIds
            | OutboxError::SequenceExhausted
            | OutboxError::UnsentNotThere
            | OutboxError::UnsentOfAnotherAccount
            | OutboxError::UnsentAlreadySent,
        )
        // A stored seen id that does not read back is local state, never a blob byte: the blob
        // stays and opens again once the row is repaired. `SeenMessageNotOwed` is local state too:
        // only the queue of an acknowledgement meets it, never an open; it is classed retryable
        // for the sake of an exhaustive match.
        | StoreError::SeenMessage(
            SeenMessageError::SeenMessageMalformed | SeenMessageError::SeenMessageNotOwed,
        )
        // The compare-and-swap of an eviction and the victims it skips are local state that the
        // commit handles itself, never a blob byte; so is the refusal of a delete the user asks
        // for or of an acceptance that left a text and that of a page size, which no open meets, and
        // the damaged setting, which an open reads as on. They are classed for the exhaustive match.
        | StoreError::MessageRequest(
            MessageRequestError::RequestChanged
            | MessageRequestError::RequestAccepted
            | MessageRequestError::RequestUnreadable
            | MessageRequestError::NotARequest
            | MessageRequestError::RequestTextsLeft
            | MessageRequestError::StrangerSettingMalformed
            | MessageRequestError::PageSizeOutOfRange,
        )
        | StoreError::Protection(_)
        | StoreError::Crypto(_)
        | StoreError::KeyRefused
        | StoreError::ReservedRecordName
        | StoreError::NoEncryption
        | StoreError::BackendPolicyNotApplied(_)
        | StoreError::StorageMissingOrPresent
        | StoreError::BackendFault(_)
        | StoreError::ContainerAuthentication
        | StoreError::RecordAuthentication
        | StoreError::RecordSetAuthentication
        | StoreError::Io(_)
        | StoreError::ProfileFormat(
            ProfileFormatError::Missing
            | ProfileFormatError::Unknown
            | ProfileFormatError::ReservedRecordName,
        )
        | StoreError::OwnDevice(
            OwnDeviceError::ObservedSetMalformed
            | OwnDeviceError::OwnDeviceNoticesMalformed
            | OwnDeviceError::ObservedSetChanged
            | OwnDeviceError::OwnDeviceNoticesChanged
            | OwnDeviceError::OwnDeviceNoticesFull
            | OwnDeviceError::RotationMarkMalformed
            | OwnDeviceError::RotationMarkChanged
            | OwnDeviceError::RotationMarkFull
            | OwnDeviceError::RotationDeadlineInvalid
            | OwnDeviceError::RotationRoundUnknown
            | OwnDeviceError::RotationLinkRefused
            | OwnDeviceError::NoticeChangeUnknown
            | OwnDeviceError::NoticeChangeAnswered,
        ) => Refusal::Retryable,
    }
}
