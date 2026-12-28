// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every refusal that stops a blob from opening, which decides whether the node may
//! delete the blob (ADR 0021 section 4, "A grantee that spams").
//!
//! A refusal is [`Refusal::Permanent`] when the blob can never open: it is decided by the blob
//! bytes, alone or against held state that only moves forward (contact versions, revoked keys,
//! pins, spent prekeys, the ratchet). The receiver confirms such a blob in the round it is classed,
//! and the node deletes it. A replay (libsignal or the seen-base-key table) is permanent. A refusal
//! is [`Refusal::Retryable`] when its cause is local and no blob byte can produce it (contention, a
//! database or I/O fault, own key material, the local clock): the blob is kept and opened again by
//! the next poll, so no honest message is ever deleted. An ambiguous variant a peer can reach is
//! permanent: the sender resends (spec section 4.5.9, "Late replicas"), while nothing recovers a
//! read window pinned by 64 kept blobs.
//!
//! Every match names every variant and has no wildcard arm, and none of these enums is
//! `non_exhaustive`: a new variant does not compile until classed.

use pigeon_core::error::CoreError;
use pigeon_crypto::{error::CryptoError, session::record::SessionRecordError};

use crate::{
    error::{CoreCause, CryptoCause, NotKept, SdkError, StoreCause, UnsentRefused},
    profile::{InboxError, ReceiveError},
};

mod linking;
mod store;

use self::{linking::of_linking_error, store::of_store_error};

/// What the receiver does with a blob that did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The blob can never open: confirm it and let the node delete it.
    Permanent,
    /// The cause is local: keep the blob and open it again on the next poll.
    Retryable,
}

/// The class of the refusal of the inbox of the profile.
pub(crate) fn of_inbox_error(error: &InboxError) -> Refusal {
    match error {
        InboxError::Linking(error) => of_linking_error(error),
        InboxError::Receive(error) => of_receive_error(error),
    }
}

/// The class of why the normal handler could not open a blob.
pub(crate) fn of_receive_error(error: &ReceiveError) -> Refusal {
    match error {
        // Three rounds inside, then kept: another handle won every swap.
        ReceiveError::Contended
        // Own state that refuses every blob.
        | ReceiveError::NoHeldPrekeys
        // Rolled back whole for the fetch of a contact's list: the blob waits at the node until
        // the hold ends; never final, so no honest message is dropped by it.
        | ReceiveError::ContactListDue => Refusal::Retryable,
        // The one-time key is gone for good; also the re-read of a delivered
        // first message.
        ReceiveError::PrekeyAlreadySpent
        // The held list joined with the attached one names no holder; the held
        // list only moves forward and a revocation is final.
        | ReceiveError::NoActiveHolder
        // The same state, decided after the one learning fetch of this open
        // (spec section 3.10.4 point 4): the second result is final.
        | ReceiveError::OwnHolderNotKept
        // The envelope bytes alone name another account under the own key.
        | ReceiveError::OwnKeyForeignClaim
        // A copy of a message shown already: the sender resealed it, and no later
        // read opens it to anything else.
        | ReceiveError::AlreadyShown
        // The sender time refusals are final for the blob, not for the copy: the blob must leave
        // the mailbox and never wedge the read window of the intro queue (ADR 0021 section 2.6.2,
        // "The sender-time refusals"); the sender seals the text again under a new blob.
        | ReceiveError::SenderTimeAhead
        | ReceiveError::AtOrBelowWatermark
        // The limits of a message request and of the list of base keys of an account are decided
        // by what the blob stores and by the requests of other strangers, never by a local
        // fault: a blob kept for a retry would pin the read window while the limit stays (ADR
        // 0014 section 2.6.2).
        | ReceiveError::RequestCapFull
        | ReceiveError::RequestSessionTooLarge
        | ReceiveError::BaseKeysFull
        // The user refuses strangers. A kept blob would pin the read window: 64 of them hide
        // every message behind them (ADR 0021 section 2.7.1).
        | ReceiveError::StrangerRefused
        // Decided by the blob, which carries no text and never will; a grant of an account that
        // the user did not accept is not kept either (ADR 0021 section 2.7).
        | ReceiveError::RequestWithoutText => Refusal::Permanent,
        ReceiveError::Records(error) => of_sdk_error(error),
        ReceiveError::Store(StoreCause(error)) => of_store_error(*error),
        ReceiveError::Core(CoreCause(error)) => of_core_error(*error),
    }
}

/// The class of the `SdkError` the contact rules gave: the store, core and
/// crypto errors by their own rows, the records a peer attached or the node
/// served as permanent, and what cannot come from any blob as retryable.
fn of_sdk_error(error: &SdkError) -> Refusal {
    match error {
        SdkError::Core(CoreCause(error)) => of_core_error(*error),
        SdkError::Crypto(CryptoCause(error)) => of_crypto_error(*error),
        SdkError::Store(StoreCause(error)) => of_store_error(*error),
        SdkError::Linking(error) => of_linking_error(error),
        // Decided by the records a peer attached or a node served for it.
        SdkError::Contact(_)
        | SdkError::PeerRecord(_)
        | SdkError::PeerEquivocation { .. }
        | SdkError::PeerBundle(_)
        | SdkError::ServedListOfAnotherAccount
        | SdkError::OwnListAsContactList
        | SdkError::ObservationOfAnotherAccount
        | SdkError::NotServedBack
        | SdkError::SessionNotConfirmed => Refusal::Permanent,
        // The node, the clock, the own records and keys, the caller: a cause
        // no blob byte can produce.
        SdkError::Registration(_)
        | SdkError::RegistrationRefused
        | SdkError::RegistrationClosed
        | SdkError::AccountLimitReached
        | SdkError::NoNodeAddress
        | SdkError::GrantNodeInvalid
        // An invitation a caller hands in: no blob byte reaches it.
        | SdkError::Invitation(_)
        | SdkError::InvitationWithoutToken
        | SdkError::EveryReachableNodeIsACardNode
        | SdkError::IntroNodeLacksKeys
        | SdkError::ReceiverOfAnotherProfile
        | SdkError::ReceiverOfAnotherNetwork
        | SdkError::ClockUnusable
        | SdkError::OwnRecordInvalid(_)
        | SdkError::OwnRecordsNotPublished
        | SdkError::Transport(_)
        | SdkError::SeedAlreadyDisplayed(_)
        | SdkError::SeedConfirmation(_)
        | SdkError::OwnKeyStandby
        | SdkError::SeedUnreadable
        | SdkError::FirstRecordsAlreadySigned
        | SdkError::FirstRecordsNotKept
        | SdkError::KeptFirstRecordsDoNotMatch
        | SdkError::OwnDeviceRemoved
        // The use of a network is local state: the blob stays at the node for the next use.
        | SdkError::NetworkNotInUse
        | SdkError::RevocationWaits { .. }
        | SdkError::PollIntervalBelowFloor { .. }
        | SdkError::NothingReceived
        | SdkError::OwnMailboxPageFull
        | SdkError::GrantNotSent(_)
        // The caps and the age limit of the own outbox: local state no blob byte can fill.
        | SdkError::OutboxFull(_)
        | SdkError::CopyExpired
        // The local chat history of a send: no blob byte reaches it.
        | SdkError::HistoryWrite(_)
        // The send gate of an identity change: a send-side refusal from the
        // local trust state, which no blob byte opens or refuses.
        | SdkError::VerifiedIdentityChanged
        // The acceptance of an account marked changed: a refusal of a user action.
        | SdkError::ChangedIdentityNotAccepted
        // The answer of a send, after it accepted a request: no blob byte produces it.
        | SdkError::RequestAcceptedNotSent(_)
        // A send to a list with no active device: a send-side refusal no blob byte produces.
        | SdkError::NoActiveDevice
        // The own custody ledger: local state no blob byte can damage.
        | SdkError::CustodyLedgerMalformed
        // The kept node of the account: local state no blob byte can damage.
        | SdkError::NodeAddressMalformed
        // The profile calls: no blob byte produces them.
        | SdkError::ProfileRefused(_)
        | SdkError::ProfileStale
        | SdkError::ProfileAccountUnknown
        | SdkError::ProfileNotAContact
        | SdkError::UnknownContact
        // The name of an own device: a call of the user, which no blob byte reaches.
        | SdkError::UnknownOwnDevice
        // The unsent texts: calls of the user, which no blob byte reaches.
        | SdkError::NotKept(
            NotKept::NotAccepted | NotKept::NoInbox | NotKept::IdentityChanged,
        )
        | SdkError::UnsentRefused(
            UnsentRefused::NotThere | UnsentRefused::OtherAccount | UnsentRefused::AlreadyStored,
        ) => Refusal::Retryable,
    }
}

/// The class of the error of the domain layer: everything the blob bytes
/// decide is permanent, the session store and the clock are local.
fn of_core_error(error: CoreError) -> Refusal {
    match error {
        CoreError::Crypto(error) => of_crypto_error(error),
        CoreError::SessionRecord(error) => of_session_record_error(error),
        CoreError::Padding(_)
        | CoreError::Envelope(_)
        | CoreError::Frame(_)
        | CoreError::Binding(_)
        | CoreError::NoSession
        | CoreError::SenderMismatch
        | CoreError::PayloadEnvelope(_)
        | CoreError::WriteGrant(_)
        | CoreError::Record(_)
        | CoreError::HandleEntry(_)
        | CoreError::Directory(_)
        | CoreError::SecretPayload(_)
        | CoreError::InvalidSeed(_)
        | CoreError::NoFreeDeviceId => Refusal::Permanent,
    }
}

/// The class of the error of the session record: a store failure and a lost
/// commit are local, the rest is the record the blob was opened on.
fn of_session_record_error(error: SessionRecordError) -> Refusal {
    match error {
        SessionRecordError::Crypto(error) => of_crypto_error(error),
        SessionRecordError::StoreFailed | SessionRecordError::CommitConflict => Refusal::Retryable,
        SessionRecordError::Refused
        | SessionRecordError::NotExportable
        | SessionRecordError::DeviceMismatch
        | SessionRecordError::NoSessionState => Refusal::Permanent,
    }
}

/// The class of the error of the cryptographic layer. `Internal` is permanent
/// on purpose: `pigeon-crypto` maps every libsignal variant it does not list to
/// it (`crates/crypto/src/keys/signal_error.rs`), so bytes of a peer can reach it.
fn of_crypto_error(error: CryptoError) -> Refusal {
    match error {
        CryptoError::SessionStoreFailed
        | CryptoError::ClockBeforeEpoch
        | CryptoError::UnpairedIdentityKeys => Refusal::Retryable,
        CryptoError::InvalidDeviceId
        | CryptoError::InvalidRegistrationId
        | CryptoError::InvalidBundle
        | CryptoError::UntrustedIdentity
        | CryptoError::MalformedMessage
        | CryptoError::DecryptionFailed
        | CryptoError::DuplicateMessage
        | CryptoError::MessageTooLarge
        | CryptoError::InvalidSignature
        | CryptoError::PinnedKeyChanged
        | CryptoError::BindingRequired
        | CryptoError::SessionBelowFloor
        | CryptoError::SessionNotSendReady
        | CryptoError::TooManyOneTimePrekeys
        | CryptoError::DuplicateOneTimePrekeyId
        | CryptoError::RetiredPrekeysHeld
        | CryptoError::Internal => Refusal::Permanent,
    }
}
