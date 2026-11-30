// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every refusal, against the table of the classifier:
//! one row per arm of every nested enum. The classifier has no
//! wildcard arm, so a new variant does not compile until it is classed; these
//! rows say what each class is, so a changed class fails a test and not only a
//! review.

use pigeon_core::{
    envelope::EnvelopeError, error::CoreError, frame::FrameError, padding::PaddingError,
};
use pigeon_crypto::{
    error::{
        AlreadyDisplayed, ConfirmError, CryptoError, DirectoryError, LocalProtectionError,
        MailboxRegistrationError, RecordError, SeedError,
    },
    secret_payload::SecretPayloadError,
    session::{binding::BindingError, record::SessionRecordError},
    write_grant::WriteGrantError,
};
use pigeon_proto::directory::RecordKind;
use pigeon_proto::payload_envelope::PayloadEnvelopeError;
use pigeon_store::error::{
    BatchSequenceError, ContactError, IdentityError, KeyFileError, MailboxError, OwnDeviceError,
    OwnRecordError, PrekeyError, ProfileFormatError, SessionError, StoreError,
};

use super::super::refusal::{Refusal, of_inbox_error, of_receive_error};
use crate::{
    contact_card::ContactCardError,
    error::{GrantRefusal, SdkError, TransportError},
    linking::{LinkingError, ReplyError},
    profile::{InboxError, ReceiveError},
};

const PERMANENT: Refusal = Refusal::Permanent;
const RETRYABLE: Refusal = Refusal::Retryable;

fn receive_row(error: &ReceiveError, class: Refusal) {
    assert_eq!(of_receive_error(error), class, "{error:?}");
}

#[test]
fn every_receive_refusal_has_the_class_of_the_holder_table() {
    receive_row(&ReceiveError::Contended, RETRYABLE);
    receive_row(&ReceiveError::NoHeldPrekeys, RETRYABLE);
    receive_row(&ReceiveError::PrekeyAlreadySpent, PERMANENT);
    receive_row(&ReceiveError::NoActiveHolder, PERMANENT);
    receive_row(&ReceiveError::OwnHolderNotKept, PERMANENT);
}

#[test]
fn every_records_refusal_is_classed_by_the_error_it_carries() {
    let rows: Vec<(SdkError, Refusal)> = vec![
        (SdkError::Core(CoreError::NoSession), PERMANENT),
        (
            SdkError::Core(CoreError::SessionRecord(SessionRecordError::StoreFailed)),
            RETRYABLE,
        ),
        (SdkError::Crypto(CryptoError::DecryptionFailed), PERMANENT),
        (SdkError::Crypto(CryptoError::SessionStoreFailed), RETRYABLE),
        (
            SdkError::Store(StoreError::Contact(ContactError::ContactPinChanged)),
            PERMANENT,
        ),
        (
            SdkError::Store(StoreError::BackendFault(Some(1))),
            RETRYABLE,
        ),
        (
            SdkError::Store(StoreError::ContainerAuthentication),
            RETRYABLE,
        ),
        (SdkError::Contact(ContactCardError::TooLarge), PERMANENT),
        (SdkError::PeerRecord(RecordError::InvalidKey), PERMANENT),
        (
            SdkError::PeerEquivocation {
                kind: RecordKind::DeviceList,
            },
            PERMANENT,
        ),
        (SdkError::PeerBundle(DirectoryError::InvalidKey), PERMANENT),
        (SdkError::ServedListOfAnotherAccount, PERMANENT),
        (SdkError::OwnListAsContactList, PERMANENT),
        (SdkError::ObservationOfAnotherAccount, PERMANENT),
        (SdkError::NotServedBack, PERMANENT),
        (SdkError::SessionNotConfirmed, PERMANENT),
        (
            SdkError::Registration(MailboxRegistrationError::InvalidSignature),
            RETRYABLE,
        ),
        (SdkError::RegistrationRefused, RETRYABLE),
        (SdkError::NoNodeAddress, RETRYABLE),
        (SdkError::EveryReachableNodeIsACardNode, RETRYABLE),
        (SdkError::IntroNodeLacksKeys, RETRYABLE),
        (SdkError::ReceiverOfAnotherProfile, RETRYABLE),
        (SdkError::ClockUnusable, RETRYABLE),
        (
            SdkError::OwnRecordInvalid(RecordError::InvalidKey),
            RETRYABLE,
        ),
        (SdkError::OwnRecordsNotPublished, RETRYABLE),
        (SdkError::Transport(TransportError::TimedOut), RETRYABLE),
        (SdkError::SeedAlreadyDisplayed(AlreadyDisplayed), RETRYABLE),
        (
            SdkError::SeedConfirmation(ConfirmError::Mismatch),
            RETRYABLE,
        ),
        (SdkError::OwnKeyStandby, RETRYABLE),
        (SdkError::SeedUnreadable, RETRYABLE),
        (SdkError::OwnDeviceRemoved, RETRYABLE),
        (
            SdkError::PollIntervalBelowFloor {
                minimum: std::time::Duration::ZERO,
            },
            RETRYABLE,
        ),
        (SdkError::NothingReceived, RETRYABLE),
        (SdkError::OwnMailboxPageFull, RETRYABLE),
        (SdkError::Linking(LinkingError::ReplyKeyKnown), PERMANENT),
        (SdkError::Linking(LinkingError::Ended), RETRYABLE),
        (
            SdkError::GrantNotSent(GrantRefusal::NotACorrespondent),
            RETRYABLE,
        ),
        (SdkError::VerifiedIdentityChanged, RETRYABLE),
        (SdkError::CustodyLedgerMalformed, RETRYABLE),
    ];
    for (error, class) in rows {
        receive_row(&ReceiveError::Records(error), class);
    }
}

#[test]
fn every_core_refusal_is_classed_as_the_holder_table_says() {
    let permanent = [
        CoreError::InvalidSeed(SeedError::TooShort),
        CoreError::Padding(PaddingError::NotAPaddedSize),
        CoreError::Envelope(EnvelopeError::Truncated),
        CoreError::Frame(FrameError::Truncated),
        CoreError::Binding(BindingError::Invalid),
        CoreError::NoSession,
        CoreError::SenderMismatch,
        CoreError::PayloadEnvelope(PayloadEnvelopeError::Empty),
        CoreError::WriteGrant(WriteGrantError::Truncated),
        CoreError::Record(RecordError::InvalidKey),
        CoreError::Directory(DirectoryError::InvalidKey),
        CoreError::SecretPayload(SecretPayloadError::Full),
        CoreError::NoFreeDeviceId,
        CoreError::SessionRecord(SessionRecordError::Refused),
        CoreError::SessionRecord(SessionRecordError::NotExportable),
        CoreError::SessionRecord(SessionRecordError::DeviceMismatch),
        CoreError::SessionRecord(SessionRecordError::NoSessionState),
    ];
    for error in permanent {
        receive_row(&ReceiveError::Core(error), PERMANENT);
    }
    let retryable = [
        // A lost commit is `Contended` already; classed the same by itself.
        CoreError::SessionRecord(SessionRecordError::CommitConflict),
        CoreError::SessionRecord(SessionRecordError::StoreFailed),
        CoreError::SessionRecord(SessionRecordError::Crypto(CryptoError::SessionStoreFailed)),
    ];
    for error in retryable {
        receive_row(&ReceiveError::Core(error), RETRYABLE);
    }
    receive_row(
        &ReceiveError::Core(CoreError::SessionRecord(SessionRecordError::Crypto(
            CryptoError::Internal,
        ))),
        PERMANENT,
    );
}

#[test]
fn every_crypto_refusal_is_classed_as_the_holder_table_says() {
    // `Internal` is permanent on purpose: `pigeon-crypto` maps every libsignal
    // variant it does not list to it, so bytes of a peer can reach it.
    let permanent = [
        CryptoError::InvalidDeviceId,
        CryptoError::InvalidRegistrationId,
        CryptoError::InvalidBundle,
        CryptoError::UntrustedIdentity,
        CryptoError::MalformedMessage,
        CryptoError::DecryptionFailed,
        CryptoError::DuplicateMessage,
        CryptoError::MessageTooLarge,
        CryptoError::InvalidSignature,
        CryptoError::InvalidDomain,
        CryptoError::PinnedKeyChanged,
        CryptoError::BindingRequired,
        CryptoError::SessionBelowFloor,
        CryptoError::SessionNotSendReady,
        CryptoError::TooManyOneTimePrekeys,
        CryptoError::DuplicateOneTimePrekeyId,
        CryptoError::RetiredPrekeysHeld,
        CryptoError::Internal,
    ];
    for error in permanent {
        receive_row(&ReceiveError::Core(CoreError::Crypto(error)), PERMANENT);
    }
    let retryable = [
        CryptoError::SessionStoreFailed,
        CryptoError::ClockBeforeEpoch,
        CryptoError::UnpairedIdentityKeys,
    ];
    for error in retryable {
        receive_row(&ReceiveError::Core(CoreError::Crypto(error)), RETRYABLE);
    }
}

/// The store refusals that the receiver classes as retryable (the table
/// of `every_store_refusal_is_classed_as_the_holder_table_says`).
const RETRYABLE_STORE_REFUSALS: &[StoreError] = &[
    StoreError::Session(SessionError::ReservedRecordName),
    StoreError::KeyFile(KeyFileError::NoProfile),
    StoreError::KeyFile(KeyFileError::AlreadyExists),
    StoreError::KeyFile(KeyFileError::KeyFileMalformed),
    StoreError::KeyFile(KeyFileError::KeyFileVersionBelowFloor),
    StoreError::KeyFile(KeyFileError::KeyFileVersionUnknown),
    StoreError::KeyFile(KeyFileError::LocatorUnusable),
    StoreError::KeyFile(KeyFileError::KindMismatch),
    StoreError::KeyFile(KeyFileError::UnlockTokenMismatch),
    StoreError::KeyFile(KeyFileError::T1LocatorNeedsAnAttempt),
    StoreError::KeyFile(KeyFileError::AttemptListFull),
    StoreError::KeyFile(KeyFileError::AttemptListMalformed),
    StoreError::KeyFile(KeyFileError::AttemptAlreadyListed),
    StoreError::KeyFile(KeyFileError::AttemptNotListed),
    StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile),
    StoreError::KeyFile(KeyFileError::KeyStoreNotReady),
    StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase),
    StoreError::Identity(IdentityError::DeviceStateMalformed),
    StoreError::Identity(IdentityError::DeviceStateVanished),
    StoreError::Identity(IdentityError::DeviceStateMismatch),
    StoreError::Identity(IdentityError::AccountMismatch),
    StoreError::Identity(IdentityError::AccountRecordMalformed),
    StoreError::Prekey(PrekeyError::PrekeyIdsMalformed),
    StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen),
    StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld),
    StoreError::Prekey(PrekeyError::PrivatePrekeysChanged),
    StoreError::Prekey(PrekeyError::PrivatePrekeysNotForThisDevice),
    StoreError::Prekey(PrekeyError::HeldPrekeysOverCap),
    StoreError::Contact(ContactError::ContactChanged),
    StoreError::Session(SessionError::SessionRecordChanged),
    StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed),
    StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer),
    StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged),
    StoreError::OwnRecord(OwnRecordError::OfferedKeysMalformed),
    StoreError::OwnRecord(OwnRecordError::OfferedKeysFull),
    StoreError::OwnRecord(OwnRecordError::OfferedKeysChanged),
    StoreError::Mailbox(MailboxError::OwnMailboxMalformed),
    StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists),
    StoreError::Mailbox(MailboxError::OwnMailboxChanged),
    StoreError::Mailbox(MailboxError::OwnMailboxNotStored),
    StoreError::Mailbox(MailboxError::OwnMailboxWriteKeyNotNew),
    StoreError::Mailbox(MailboxError::OwnMailboxVersionExhausted),
    StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen),
    StoreError::Mailbox(MailboxError::ReceivedGrantMalformed),
    StoreError::Mailbox(MailboxError::SenderAddressInvalid),
    StoreError::Mailbox(MailboxError::ReceivedGrantMailboxChanged),
    StoreError::Mailbox(MailboxError::ReceivedGrantConflict),
    StoreError::Mailbox(MailboxError::ReceivedGrantChanged),
    StoreError::Contact(ContactError::CorrespondentMalformed),
    StoreError::Contact(ContactError::TrustMalformed),
    StoreError::Contact(ContactError::TrustChanged),
    StoreError::Session(SessionError::SeenBaseKeyMalformed),
    StoreError::Session(SessionError::SeenBaseKeyStored),
    StoreError::BatchSequence(BatchSequenceError::NodePeerIdInvalid),
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceMalformed),
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceNotHigher),
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceChanged),
    StoreError::KeyRefused,
    StoreError::NoEncryption,
    StoreError::StorageMissingOrPresent,
    StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed),
    StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesMalformed),
    StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged),
    StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesChanged),
    StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull),
    StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved),
    StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed),
    StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged),
    StoreError::OwnDevice(OwnDeviceError::RotationMarkFull),
    StoreError::OwnDevice(OwnDeviceError::RotationDeadlineInvalid),
    StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown),
    StoreError::OwnDevice(OwnDeviceError::NoticeChangeUnknown),
    StoreError::OwnDevice(OwnDeviceError::NoticeChangeAnswered),
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed),
    StoreError::Contact(ContactError::ContactDeviceNoticesFull),
    StoreError::Contact(ContactError::ContactDeviceNoticesChanged),
    StoreError::BackendFault(None),
    StoreError::KeyFile(KeyFileError::InvalidPath),
    StoreError::BackendFault(Some(1)),
    StoreError::ContainerAuthentication,
    StoreError::RecordAuthentication,
    StoreError::RecordSetAuthentication,
    StoreError::ProfileFormat(ProfileFormatError::Missing),
    StoreError::ProfileFormat(ProfileFormatError::Unknown),
    StoreError::ProfileFormat(ProfileFormatError::ReservedRecordName),
    StoreError::Io(std::io::ErrorKind::NotFound),
    StoreError::BackendPolicyNotApplied("a policy"),
    StoreError::Protection(LocalProtectionError::Malformed),
    StoreError::Crypto(CryptoError::Internal),
];

#[test]
fn every_store_refusal_is_classed_as_the_holder_table_says() {
    let permanent = [
        StoreError::Contact(ContactError::ContactMalformed),
        StoreError::Contact(ContactError::ContactRevokedKeysFull),
        StoreError::Contact(ContactError::ContactNotNewer),
        StoreError::Contact(ContactError::ContactPinChanged),
        StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange),
        StoreError::Session(SessionError::SessionRecordNotWritten),
    ];
    for error in permanent {
        receive_row(&ReceiveError::Store(error), PERMANENT);
    }
    for error in RETRYABLE_STORE_REFUSALS {
        receive_row(&ReceiveError::Store(*error), RETRYABLE);
    }
}

#[test]
fn the_linking_handler_refusals_are_classed_by_what_decides_them() {
    let reply = LinkingError::ReplyUnreadable(ReplyError::Truncated);
    assert_eq!(of_inbox_error(&InboxError::Linking(reply)), PERMANENT);
    for error in [
        LinkingError::ReplyClaimNotTemporary,
        LinkingError::ReplyKeyIsTemporary,
        LinkingError::ReplyKeyKnown,
        LinkingError::ReplyGrantForUnknownNetwork,
        LinkingError::AnotherDeviceAnswered,
    ] {
        assert_eq!(of_inbox_error(&InboxError::Linking(error)), PERMANENT);
    }
    for error in [
        LinkingError::Transport(TransportError::TimedOut),
        LinkingError::ClockUnusable,
        LinkingError::ReplyNotWritable(ReplyError::Truncated),
        LinkingError::Crypto(CryptoError::SessionStoreFailed),
    ] {
        assert_eq!(of_inbox_error(&InboxError::Linking(error)), RETRYABLE);
    }
    assert_eq!(
        of_inbox_error(&InboxError::Linking(LinkingError::Crypto(
            CryptoError::Internal
        ))),
        PERMANENT
    );
    assert_eq!(
        of_inbox_error(&InboxError::Receive(ReceiveError::Contended)),
        RETRYABLE
    );
}
