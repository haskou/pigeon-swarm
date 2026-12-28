// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every refusal, against the table of the classifier:
//! one row per arm of every nested enum. The classifier has no
//! wildcard arm, so a new variant does not compile until it is classed; these
//! rows say what each class is, so a changed class fails a test and not only a
//! review.

use pigeon_core::{
    envelope::EnvelopeError,
    error::CoreError,
    frame::FrameError,
    history::charge::Scope,
    outbox::{
        settings::CapKind,
        state::{TransitionRefused, Trigger},
    },
    padding::PaddingError,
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
use pigeon_proto::payload_envelope::PayloadEnvelopeError;
use pigeon_store::error::{
    BatchSequenceError, ContactError, HistoryError, IdentityError, KeyFileError, MailboxError,
    MessageRequestError, OutboxError, OwnDeviceError, OwnRecordError, PrekeyError,
    ProfileFormatError, SeenMessageError, SessionError, StoreError,
};

use super::super::refusal::{Refusal, of_inbox_error, of_receive_error};
use crate::{
    contact_card::ContactCardError,
    error::{
        AlreadyDisplayedCause, ConfirmCause, CoreCause, CryptoCause, GrantRefusal, NotKept,
        PeerBundleCause, RecordCause, RegistrationCause, SdkError, StoreCause, TransportError,
        UnsentRefused,
    },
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
    receive_row(&ReceiveError::ContactListDue, RETRYABLE);
    receive_row(&ReceiveError::PrekeyAlreadySpent, PERMANENT);
    receive_row(&ReceiveError::AlreadyShown, PERMANENT);
    receive_row(&ReceiveError::SenderTimeAhead, PERMANENT);
    receive_row(&ReceiveError::AtOrBelowWatermark, PERMANENT);
    receive_row(&ReceiveError::NoActiveHolder, PERMANENT);
    receive_row(&ReceiveError::OwnHolderNotKept, PERMANENT);
    receive_row(&ReceiveError::RequestCapFull, PERMANENT);
    receive_row(&ReceiveError::RequestSessionTooLarge, PERMANENT);
    receive_row(&ReceiveError::BaseKeysFull, PERMANENT);
    receive_row(&ReceiveError::StrangerRefused, PERMANENT);
    receive_row(&ReceiveError::RequestWithoutText, PERMANENT);
}

#[test]
fn every_records_refusal_is_classed_by_the_error_it_carries() {
    let rows: Vec<(SdkError, Refusal)> = vec![
        (SdkError::Core(CoreCause(CoreError::NoSession)), PERMANENT),
        (
            SdkError::Core(CoreCause(CoreError::SessionRecord(
                SessionRecordError::StoreFailed,
            ))),
            RETRYABLE,
        ),
        (
            SdkError::Crypto(CryptoCause(CryptoError::DecryptionFailed)),
            PERMANENT,
        ),
        (
            SdkError::Crypto(CryptoCause(CryptoError::SessionStoreFailed)),
            RETRYABLE,
        ),
        (
            SdkError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactPinChanged,
            ))),
            PERMANENT,
        ),
        (
            SdkError::Store(StoreCause(StoreError::BackendFault(Some(1)))),
            RETRYABLE,
        ),
        (
            SdkError::Store(StoreCause(StoreError::ContainerAuthentication)),
            RETRYABLE,
        ),
        (SdkError::Contact(ContactCardError::TooLarge), PERMANENT),
        (
            SdkError::PeerRecord(RecordCause(RecordError::InvalidKey)),
            PERMANENT,
        ),
        (
            SdkError::PeerEquivocation {
                kind: crate::identifiers::RecordKind::DeviceList,
            },
            PERMANENT,
        ),
        (
            SdkError::PeerBundle(PeerBundleCause(DirectoryError::InvalidKey)),
            PERMANENT,
        ),
        (SdkError::ServedListOfAnotherAccount, PERMANENT),
        (SdkError::OwnListAsContactList, PERMANENT),
        (SdkError::ObservationOfAnotherAccount, PERMANENT),
        (SdkError::NotServedBack, PERMANENT),
        (SdkError::SessionNotConfirmed, PERMANENT),
    ];
    for (error, class) in rows {
        receive_row(&ReceiveError::Records(error), class);
    }
}

#[test]
fn every_records_refusal_of_this_device_is_classed_by_the_error_it_carries() {
    let rows: Vec<(SdkError, Refusal)> = vec![
        (SdkError::EveryReachableNodeIsACardNode, RETRYABLE),
        (SdkError::IntroNodeLacksKeys, RETRYABLE),
        (SdkError::ReceiverOfAnotherProfile, RETRYABLE),
        (SdkError::ReceiverOfAnotherNetwork, RETRYABLE),
        (SdkError::ClockUnusable, RETRYABLE),
        (
            SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidKey)),
            RETRYABLE,
        ),
        (SdkError::OwnRecordsNotPublished, RETRYABLE),
        (SdkError::Transport(TransportError::TimedOut), RETRYABLE),
        (
            SdkError::SeedAlreadyDisplayed(AlreadyDisplayedCause(AlreadyDisplayed)),
            RETRYABLE,
        ),
        (
            SdkError::SeedConfirmation(ConfirmCause(ConfirmError::Mismatch)),
            RETRYABLE,
        ),
        (SdkError::OwnKeyStandby, RETRYABLE),
        (SdkError::SeedUnreadable, RETRYABLE),
        (SdkError::FirstRecordsAlreadySigned, RETRYABLE),
        (SdkError::FirstRecordsNotKept, RETRYABLE),
        (SdkError::KeptFirstRecordsDoNotMatch, RETRYABLE),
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
        (SdkError::ChangedIdentityNotAccepted, RETRYABLE),
        (SdkError::CustodyLedgerMalformed, RETRYABLE),
        (SdkError::NodeAddressMalformed, RETRYABLE),
        (SdkError::NotKept(NotKept::NotAccepted), RETRYABLE),
        (SdkError::NotKept(NotKept::NoInbox), RETRYABLE),
        (SdkError::NotKept(NotKept::IdentityChanged), RETRYABLE),
        (SdkError::UnsentRefused(UnsentRefused::NotThere), RETRYABLE),
        (
            SdkError::UnsentRefused(UnsentRefused::OtherAccount),
            RETRYABLE,
        ),
        (
            SdkError::UnsentRefused(UnsentRefused::AlreadyStored),
            RETRYABLE,
        ),
    ];
    for (error, class) in rows {
        receive_row(&ReceiveError::Records(error), class);
    }
}

#[test]
fn every_refusal_of_the_registration_at_a_node_is_retryable() {
    let rows = [
        SdkError::Registration(RegistrationCause(
            MailboxRegistrationError::InvalidSignature,
        )),
        SdkError::RegistrationRefused,
        SdkError::RegistrationClosed,
        SdkError::AccountLimitReached,
        SdkError::NoNodeAddress,
        SdkError::GrantNodeInvalid,
    ];
    for error in rows {
        receive_row(&ReceiveError::Records(error), RETRYABLE);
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
        receive_row(&ReceiveError::Core(CoreCause(error)), PERMANENT);
    }
    let retryable = [
        // A lost commit is `Contended` already; classed the same by itself.
        CoreError::SessionRecord(SessionRecordError::CommitConflict),
        CoreError::SessionRecord(SessionRecordError::StoreFailed),
        CoreError::SessionRecord(SessionRecordError::Crypto(CryptoError::SessionStoreFailed)),
    ];
    for error in retryable {
        receive_row(&ReceiveError::Core(CoreCause(error)), RETRYABLE);
    }
    receive_row(
        &ReceiveError::Core(CoreCause(CoreError::SessionRecord(
            SessionRecordError::Crypto(CryptoError::Internal),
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
        receive_row(
            &ReceiveError::Core(CoreCause(CoreError::Crypto(error))),
            PERMANENT,
        );
    }
    let retryable = [
        CryptoError::SessionStoreFailed,
        CryptoError::ClockBeforeEpoch,
        CryptoError::UnpairedIdentityKeys,
    ];
    for error in retryable {
        receive_row(
            &ReceiveError::Core(CoreCause(CoreError::Crypto(error))),
            RETRYABLE,
        );
    }
}

/// The store refusals that the receiver classes as retryable (the table
/// of `every_store_refusal_is_classed_as_the_holder_table_says`).
const RETRYABLE_STORE_REFUSALS: &[StoreError] = &[
    StoreError::ReservedRecordName,
    StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed),
    StoreError::SeenMessage(SeenMessageError::SeenMessageNotOwed),
    StoreError::MessageRequest(MessageRequestError::RequestChanged),
    StoreError::MessageRequest(MessageRequestError::RequestAccepted),
    StoreError::Session(SessionError::BaseKeyListChanged),
    StoreError::Session(SessionError::BaseKeyOwnerChanged),
    StoreError::MessageRequest(MessageRequestError::RequestUnreadable),
    StoreError::MessageRequest(MessageRequestError::NotARequest),
    StoreError::MessageRequest(MessageRequestError::RequestTextsLeft),
    StoreError::MessageRequest(MessageRequestError::StrangerSettingMalformed),
    StoreError::MessageRequest(MessageRequestError::PageSizeOutOfRange),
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
    StoreError::Contact(ContactError::HeardFromMalformed),
    StoreError::Contact(ContactError::TrustMalformed),
    StoreError::Contact(ContactError::TrustChanged),
    StoreError::Session(SessionError::SeenBaseKeyMalformed),
    StoreError::Session(SessionError::SeenBaseKeyStored),
    StoreError::BatchSequence(BatchSequenceError::NodePeerIdInvalid),
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceMalformed),
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceNotHigher),
    StoreError::BatchSequence(BatchSequenceError::BatchSequenceChanged),
    StoreError::History(HistoryError::HistoryDamaged),
    StoreError::History(HistoryError::HistoryMalformed),
    StoreError::History(HistoryError::CursorOutOfRange),
    StoreError::History(HistoryError::HistoryCounterOverflow),
    StoreError::History(HistoryError::HistoryFull(Scope::Conversation)),
    StoreError::History(HistoryError::HistoryFull(Scope::Profile)),
    StoreError::History(HistoryError::PageSizeOutOfRange),
    StoreError::History(HistoryError::MessageUnknown),
    StoreError::Outbox(OutboxError::OutboxFull(CapKind::Device)),
    StoreError::Outbox(OutboxError::CopyInvalid),
    StoreError::Outbox(OutboxError::AddressInvalid),
    StoreError::Outbox(OutboxError::RecordMalformed),
    StoreError::Outbox(OutboxError::Transition(TransitionRefused {
        from: None,
        trigger: Trigger::NodeAccepted,
    })),
    StoreError::Outbox(OutboxError::NotAnEnding),
    StoreError::Outbox(OutboxError::SequenceExhausted),
    StoreError::Outbox(OutboxError::UnsentNotThere),
    StoreError::Outbox(OutboxError::UnsentOfAnotherAccount),
    StoreError::Outbox(OutboxError::UnsentAlreadySent),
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
        StoreError::Contact(ContactError::ContactNotNewer),
        StoreError::Contact(ContactError::ContactPinChanged),
        StoreError::Contact(ContactError::ContactTombstoneMalformed),
        StoreError::Contact(ContactError::ContactUnknown),
        StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange),
        StoreError::Session(SessionError::SessionRecordNotWritten),
        StoreError::MessageRequest(MessageRequestError::RequestMalformed),
        StoreError::Session(SessionError::BaseKeyListMalformed),
    ];
    for error in permanent {
        receive_row(&ReceiveError::Store(StoreCause(error)), PERMANENT);
    }
    for error in RETRYABLE_STORE_REFUSALS {
        receive_row(&ReceiveError::Store(StoreCause(*error)), RETRYABLE);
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
    ] {
        assert_eq!(of_inbox_error(&InboxError::Linking(error)), PERMANENT);
    }
    for error in [
        LinkingError::Transport(TransportError::TimedOut),
        LinkingError::ClockUnusable,
        LinkingError::ReplyNotWritable(ReplyError::Truncated),
        LinkingError::Crypto(CryptoCause(CryptoError::SessionStoreFailed)),
    ] {
        assert_eq!(of_inbox_error(&InboxError::Linking(error)), RETRYABLE);
    }
    assert_eq!(
        of_inbox_error(&InboxError::Linking(LinkingError::Crypto(CryptoCause(
            CryptoError::Internal
        )))),
        PERMANENT
    );
    assert_eq!(
        of_inbox_error(&InboxError::Receive(ReceiveError::Contended)),
        RETRYABLE
    );
}
