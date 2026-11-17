// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every refusal, against the table of the holder note
//! (SL-HOLD-PS169): one row per arm of every nested enum. The classifier has no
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
use pigeon_net::directory::RecordKind;
use pigeon_proto::payload_envelope::PayloadEnvelopeError;
use pigeon_store::error::StoreError;

use super::super::refusal::{Refusal, of_inbox_error, of_receive_error};
use crate::{
    contact_card::ContactCardError,
    error::{GrantRefusal, SdkError, TransportError},
    linking::{LinkingError, ReplyError},
    profile::{AuthorizationError, InboxError, ReceiveError},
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
        (SdkError::Store(StoreError::ContactPinChanged), PERMANENT),
        (SdkError::Store(StoreError::Sqlite(1)), RETRYABLE),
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
        (SdkError::Linking(LinkingError::ReplyKeyKnown), PERMANENT),
        (SdkError::Linking(LinkingError::Ended), RETRYABLE),
        (
            SdkError::GrantNotSent(GrantRefusal::NotACorrespondent),
            RETRYABLE,
        ),
        (SdkError::VerifiedIdentityChanged, RETRYABLE),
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

#[test]
fn every_store_refusal_is_classed_as_the_holder_table_says() {
    let permanent = [
        StoreError::ContactMalformed,
        StoreError::ContactRevokedKeysFull,
        StoreError::ContactNotNewer,
        StoreError::ContactPinChanged,
        StoreError::PrekeyIdOutOfRange,
        StoreError::SessionRecordNotWritten,
    ];
    for error in permanent {
        receive_row(&ReceiveError::Store(error), PERMANENT);
    }
    let retryable = [
        StoreError::ReservedRecordName,
        StoreError::NoProfile,
        StoreError::AlreadyExists,
        StoreError::KeyFileMalformed,
        StoreError::KeyFileVersionBelowFloor,
        StoreError::KeyFileVersionUnknown,
        StoreError::LocatorUnusable,
        StoreError::KindMismatch,
        StoreError::UnlockTokenMismatch,
        StoreError::T1LocatorNeedsAnAttempt,
        StoreError::AttemptListFull,
        StoreError::AttemptListMalformed,
        StoreError::AttemptAlreadyListed,
        StoreError::AttemptNotListed,
        StoreError::WrapOfAnotherKeyFile,
        StoreError::KeyStoreNotReady,
        StoreError::LockOfAnotherDatabase,
        StoreError::DeviceStateMalformed,
        StoreError::DeviceStateVanished,
        StoreError::DeviceStateMismatch,
        StoreError::AccountMismatch,
        StoreError::AccountRecordMalformed,
        StoreError::PrekeyIdsMalformed,
        StoreError::PrivatePrekeysDoNotOpen,
        StoreError::PrivatePrekeysAlreadyHeld,
        StoreError::PrivatePrekeysChanged,
        StoreError::PrivatePrekeysNotForThisDevice,
        StoreError::HeldPrekeysOverCap,
        StoreError::ContactChanged,
        StoreError::SessionRecordChanged,
        StoreError::OwnRecordsMalformed,
        StoreError::OwnRecordsNotNewer,
        StoreError::OwnRecordsChanged,
        StoreError::OfferedKeysMalformed,
        StoreError::OfferedKeysFull,
        StoreError::OfferedKeysChanged,
        StoreError::OwnMailboxMalformed,
        StoreError::OwnMailboxAlreadyExists,
        StoreError::OwnMailboxChanged,
        StoreError::OwnMailboxNotStored,
        StoreError::OwnMailboxWriteKeyNotNew,
        StoreError::OwnMailboxVersionExhausted,
        StoreError::MailboxKeyDoesNotOpen,
        StoreError::ReceivedGrantMalformed,
        StoreError::SenderAddressInvalid,
        StoreError::ReceivedGrantMailboxChanged,
        StoreError::ReceivedGrantConflict,
        StoreError::ReceivedGrantChanged,
        StoreError::CorrespondentMalformed,
        StoreError::TrustMalformed,
        StoreError::TrustChanged,
        StoreError::SeenBaseKeyMalformed,
        StoreError::SeenBaseKeyStored,
        StoreError::NodePeerIdInvalid,
        StoreError::BatchSequenceMalformed,
        StoreError::BatchSequenceNotHigher,
        StoreError::BatchSequenceChanged,
        StoreError::WrongDatabaseKey,
        StoreError::NotSqlcipher,
        StoreError::DatabaseFile,
        StoreError::ObservedSetMalformed,
        StoreError::OwnDeviceNoticesMalformed,
        StoreError::ObservedSetChanged,
        StoreError::OwnDeviceNoticesChanged,
        StoreError::OwnDeviceNoticesFull,
        StoreError::OwnRecordsUnobserved,
        StoreError::RotationMarkMalformed,
        StoreError::RotationMarkChanged,
        StoreError::RotationMarkFull,
        StoreError::NoticeChangeUnknown,
        StoreError::NoticeChangeAnswered,
        StoreError::ContactDeviceNoticesMalformed,
        StoreError::ContactDeviceNoticesFull,
        StoreError::ContactDeviceNoticesChanged,
        StoreError::SqliteDriver,
        StoreError::InvalidPath,
        StoreError::Sqlite(1),
        StoreError::Io(std::io::ErrorKind::NotFound),
        StoreError::PolicyNotApplied("a policy"),
        StoreError::Protection(LocalProtectionError::Malformed),
        StoreError::Crypto(CryptoError::Internal),
    ];
    for error in retryable {
        receive_row(&ReceiveError::Store(error), RETRYABLE);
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
        LinkingError::OwnDeviceRemoved,
        LinkingError::Authorization(AuthorizationError::ForAnotherDevice),
        LinkingError::ReplyNotWritable(ReplyError::Truncated),
        LinkingError::OwnStandingUnreadable(Box::new(SdkError::ClockUnusable)),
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
