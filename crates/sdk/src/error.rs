// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the `sdk`. No variant carries a key, a seed, a plaintext or a
//! blob.

use std::time::Duration;

use pigeon_core::{error::CoreError, grants::gate::GrantRefusal as CoreGrantRefusal};
use pigeon_crypto::error::{
    AlreadyDisplayed, ConfirmError, CryptoError, DirectoryError, MailboxRegistrationError,
    RecordError,
};
use pigeon_proto::directory::ErrorCode as DirectoryErrorCode;
use pigeon_proto::invitation::InvitationError;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::error::{ContactError, MailboxError, StoreError};

use crate::{
    contact_card::ContactCardError, identifiers::RecordKind, linking::LinkingError,
    messenger::OutboxCap, profile::HistoryWriteError,
};

mod cause;

pub(crate) use cause::from_lower;
pub use cause::{
    AlreadyDisplayedCause, ConfirmCause, CoreCause, CryptoCause, IdentityKeyCause, KdfCause,
    LinkingBundleCause, PasswordCause, PeerBundleCause, ProfileRecordCause, ProtectionCause,
    ProvisioningCause, RecordCause, RecordEncodingCause, RegistrationCause, SeedCause,
    SeedRefusalKind, StoreCause,
};
pub use pigeon_new_device::{TransportCause, TransportError};

/// Why no write grant goes to a device (spec section 4.5.5). A text message then goes without a
/// grant; a grant-only message is refused. No variant names the account or the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GrantRefusal {
    /// The peer is not an accepted correspondent: an account this device started a conversation
    /// with, replied to, or added as a contact.
    #[error("the account is not an accepted correspondent")]
    NotACorrespondent,
    /// This device has no mailbox in the network, so it has nothing to grant there.
    #[error("this device has no mailbox in the network")]
    NoOwnMailbox,
    /// This device has a mailbox in the network, but no node that reads it in this run holds its
    /// current registration, so a grant would name no node a contact could write to.
    #[error("this device has no node that holds its mailbox in the network")]
    NoMailboxNode,
    /// The verified `IdentityDoc` the profile holds for the peer does not list the network.
    #[error("the peer does not list the network")]
    NetworkNotListed,
}

impl GrantRefusal {
    /// The refusal as this crate holds it, from the verdict of the rule in `pigeon-core`.
    pub(crate) const fn from_core(refusal: CoreGrantRefusal) -> Self {
        match refusal {
            CoreGrantRefusal::NotACorrespondent => Self::NotACorrespondent,
            CoreGrantRefusal::NoOwnMailbox => Self::NoOwnMailbox,
            CoreGrantRefusal::NoMailboxNode => Self::NoMailboxNode,
            CoreGrantRefusal::NetworkNotListed => Self::NetworkNotListed,
        }
    }
}

/// Whether the node answered `error` with a refusal of this request: the
/// record, the proof or the device is refused, and asking again gets the same
/// answer. A failed connection or request, a timeout, a node that reports
/// an internal failure and a `Put` timestamp outside the node's window
/// (the own clock) are no answer about the request: a later try can
/// succeed. The rotation passes over what a node refused and waits for its
/// next attempt on everything else (`messenger/rotation_run.rs`).
pub(crate) const fn is_refusal(error: &TransportError) -> bool {
    match error {
        TransportError::Rejected(code) => !matches!(code, ErrorCode::Internal),
        TransportError::DirectoryRefused { code, .. } => {
            !matches!(code, DirectoryErrorCode::Internal)
        }
        TransportError::InvalidAddress
        | TransportError::Build(_)
        | TransportError::Connect(_)
        | TransportError::Request(_)
        | TransportError::TimedOut
        | TransportError::Proof(_)
        | TransportError::TimestampRefused { .. }
        | TransportError::UnexpectedResponse => false,
    }
}

/// Whether `error` says nothing about the request: the node gave no answer about it, and a later
/// try can succeed. Everything that [`is_refusal`] does not name.
pub(crate) const fn is_silence(error: &TransportError) -> bool {
    !is_refusal(error)
}

/// Why one intro blob was not left in the queue of a contact's device (ADR
/// 0021 section 2.7).
///
/// The variants are the distinctions a sender needs to pace itself (ADR 0022
/// section 2.4, item 3): a refused ticket, a refused or full queue and a
/// broken connection call for different waits. No variant carries the blob,
/// a ticket, a proof or a key, and the node's answers are mapped to the
/// variant and dropped: the node says `DENIED` for every refusal of a ticket
/// and no reason with it, so this type invents none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IntroSendError {
    /// The blob is not a size the node stores in an intro queue: no longer
    /// than the smallest bucket, or longer than the largest blob. Nothing was
    /// sent and no ticket was taken, so the scarce tickets of the device are
    /// untouched (ADR 0021 section 2.7, step 2).
    #[error("the blob is not a size an intro queue stores")]
    BlobSizeRefused,
    /// The node refused to issue a ticket for the device. It gives one answer
    /// for a limiter that is spent, a device it does not serve, an unknown
    /// account and a revoked key, so the sender cannot tell them apart.
    #[error("the node refused an intro ticket for the device")]
    TicketRefused,
    /// The node took the ticket and refused the blob (`DENIED` or `INVALID`).
    /// The ticket is spent: a retry asks for a new one.
    #[error("the node refused the intro blob")]
    PutRefused,
    /// The node took the ticket and the queue has no room for the blob
    /// (`QUOTA_EXCEEDED`, ADR 0021 section 2.7, step 2): the share of this
    /// sender in the queue or the intro budget of the node is used up.
    #[error("the intro queue of the device is full")]
    QueueFull,
    /// The connection failed, or the node answered something this request
    /// cannot be answered with.
    #[error(transparent)]
    Transport(#[from] TransportError),
}

/// Everything the messenger can fail with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SdkError {
    /// The domain layer refused (bad card, bad seed, crypto failure).
    #[error(transparent)]
    Core(CoreCause),
    /// The contact card is not valid.
    #[error(transparent)]
    Contact(#[from] ContactCardError),
    /// A cryptographic operation of the mailbox key failed.
    #[error(transparent)]
    Crypto(CryptoCause),
    /// The registration record of a mailbox could not be built.
    #[error(transparent)]
    Registration(RegistrationCause),
    /// The node refused the registration record of a mailbox twice: the
    /// current version and, after the owner rotated to the next one, that too
    /// (ADR 0021 section 2.3). The node does not say why.
    #[error("the node refused the mailbox registration, also after a rotation")]
    RegistrationRefused,
    /// The node answered `REGISTRATION_CLOSED` to the first publication of an account (its owner
    /// takes no new account, ADR 0014 section 2.4.1; the kept records stay unconfirmed) or to the
    /// first registration of a mailbox at that node (its admission is closed, or it does not
    /// accept the token the device held: one answer for both, ADR 0021 section 2.3.1). For a
    /// mailbox the answer follows the check of the signed record. For an account the node answers
    /// before it checks a signature (ADR 0014 section 2.4.1), so this policy is not secret.
    #[error("the node takes no new account or mailbox from this device: RegistrationClosed")]
    RegistrationClosed,
    /// The node answered `QUOTA_EXCEEDED` to the first `IdentityDoc` of an account: it says that
    /// it holds as many accounts as its owner lets in through it (`max_identities`, ADR 0014
    /// section 2.4.1). The kept records stay unconfirmed and can be sent to the node again: a
    /// place can come free. The answer is the word of the node, before it checks a signature.
    #[error("this node says it takes no more accounts now: AccountLimitReached")]
    AccountLimitReached,
    /// A public invitation was refused by its reader: a cap, the canonical
    /// form, the shape of an entry or the expiry. The text says only that the
    /// invitation is not valid and never echoes it. Nothing was kept.
    #[error(transparent)]
    Invitation(#[from] InvitationError),
    /// A public invitation holds no admission token, so there is nothing to
    /// keep. Nothing was kept.
    #[error("the invitation carries no admission token")]
    InvitationWithoutToken,
    /// No node address was given for the mailbox of a network.
    #[error("no node address was given")]
    NoNodeAddress,
    /// The node address of a write grant is not a canonical node address: the
    /// grant of this device's mailbox cannot name it, or a grant held names one
    /// that no `Put` may go to (ADR 0021 section 2.16.1). It carries no address.
    #[error("the node address of a write grant is not a canonical node address")]
    GrantNodeInvalid,
    /// At least two distinct nodes are reachable and every one is a node of the
    /// card the device sends to, so no class U node is left that its class N
    /// traffic does not reach (spec section 4.5.12; ADR 0021 section 2.13). One
    /// reachable node would take both classes; this is the refusal of the
    /// several-node case.
    #[error("every reachable node is a node of the card; give a node outside the card")]
    EveryReachableNodeIsACardNode,
    /// A node a contact card would name for the intro queue of this device does
    /// not serve that queue (it answered `DENIED` to the read of the own intro
    /// queue), so it holds no published keys of this device and a sender that
    /// was sent there could not start a session (ADR
    /// 0021 section 2.7). The card is not written. The probe takes nothing from
    /// the pool of one-time prekeys.
    #[error("the intro node does not serve the intro queue of this device")]
    IntroNodeLacksKeys,
    /// The receiver given to a send belongs to another profile than the
    /// messenger's: a device has one profile, one linking state and one reader
    /// of its own mailbox (rule A1 of ADR 0025 section 2.8.4).
    #[error("the receiver belongs to another profile than the messenger")]
    ReceiverOfAnotherProfile,
    /// The receiver given to a send or a resend reads the mailbox of another network than the one
    /// of the call: a text is sent in one network, and its acknowledgement comes back there (ADR
    /// 0021 section 2.6.2). Nothing was asked or written.
    #[error("the receiver reads another network than the one of the call")]
    ReceiverOfAnotherNetwork,
    /// This device does not use the network: the user ended its use here ([`Handle::end_network`]),
    /// or it has no inbox there. Work that began before the end gets this too, also when the network
    /// is in use again since. Nothing was asked or written by the step that was refused.
    /// [`Handle::use_network_again`] takes a network back whose use ended.
    ///
    /// [`Handle::end_network`]: crate::Handle::end_network
    /// [`Handle::use_network_again`]: crate::Handle::use_network_again
    #[error("this device does not use the network")]
    NetworkNotInUse,
    /// The use of a network was not ended, because the newest revocation of an own device has not
    /// reached that network, so the revoked device may still have access there. Nothing was
    /// changed. The caller tells the network first, or says to go on.
    #[error("a revoked device may still have access in the network")]
    RevocationWaits {
        /// It is not known whether the revocation has reached the network: the record of the
        /// networks it has not reached cannot be read.
        record_unreadable: bool,
    },
    /// A queued copy was past its age limit when it was to be sent (or its age cannot be proven:
    /// the clock moved back), so it ended as failed and was not sent.
    #[error("the queued copy was past its age limit")]
    CopyExpired,
    /// The clock reads a time before 1970 or one that does not fit 64 bits of
    /// milliseconds, so no write timestamp can be made.
    #[error("the clock cannot give a write timestamp")]
    ClockUnusable,
    /// A signed record of a peer (`IdentityDoc`, `DeviceList`) was refused by
    /// its verifier.
    #[error(transparent)]
    PeerRecord(RecordCause),
    /// A record of this account's own, stored by the profile or just signed
    /// for it, was refused by the verifier receivers apply. It has its own
    /// variant, apart from [`SdkError::PeerRecord`], because the failure is
    /// ours and not a peer's: the bytes are ones this device signed, so a
    /// failure means the stored copy is corrupted or was tampered with, or the
    /// local signer built a record that receivers would refuse. A caller must
    /// not treat it as a peer misbehaving (no contact to flag, nothing to
    /// retry against another node). It carries only the verifier's reason,
    /// never record bytes or keys.
    #[error("a record of this account's own does not verify")]
    OwnRecordInvalid(#[source] RecordCause),
    /// The node served, for the version a contact already holds, a record
    /// other than the held one, and its signatures verify: two records signed
    /// for one version (ADR 0014 section 2.9).
    #[error("the node served another {kind:?} signed for the version already held")]
    PeerEquivocation {
        /// The kind of the record.
        kind: RecordKind,
    },
    /// The device bundle of a peer, or its one-time prekey, was refused by its
    /// verifier, or the `DeviceList` does not list the device as active.
    #[error(transparent)]
    PeerBundle(PeerBundleCause),
    /// The profile could not give or take its records.
    #[error(transparent)]
    Store(StoreCause),
    /// The stored session with the device is `0x01`: bound here by a first
    /// message and **not confirmed** by a `DeviceList` fetch (ADR 0011 section
    /// 2.6, rules R2 to R4), and the fetch of rule R3 gave nothing that may
    /// confirm it (a list older than the one held, which teaches no
    /// revocation). Nothing was sealed and the record is still `0x01`. The
    /// messenger keeps a text of a stored contact as a pending message and seals it after a
    /// later answer (ADR 0021 section 2.6.2, "Pending"); any other message, a grant-only one
    /// included, fails with this error and the caller keeps it.
    #[error("the session with this device is not confirmed yet")]
    SessionNotConfirmed,
    /// The profile holds no published `IdentityDoc` and `DeviceList` of its
    /// own, which a first message to a device must attach (ADR 0011 section
    /// 2.6), so nothing was sealed.
    #[error("the profile has not published its own records")]
    OwnRecordsNotPublished,
    /// A cap of the outbox is reached: nothing was sealed, no ratchet moved and
    /// no copy was queued, so the message was not sent (ADR 0021 section 2.6).
    #[error("the outbox is full: {0:?} cap reached")]
    OutboxFull(OutboxCap),
    /// The text of a message could not be written to the local chat history in
    /// the transaction of the first copy of a send: nothing of the send was
    /// committed, no ratchet moved and nothing was sent; only the accepted
    /// correspondent record of the contact, written before the first seal,
    /// stays. The caller still has the text and may send it again. A refusal of a later copy is no error:
    /// the send reports the copies it committed and marks the other devices as
    /// failed ([`Delivery::Failed`](crate::messenger::Delivery::Failed)).
    #[error(transparent)]
    HistoryWrite(#[from] HistoryWriteError),
    /// The device list of the recipient, as the send just fetched and stored it,
    /// has no active device: there is nothing to seal and nothing to send. No
    /// history row, copy or kept text was written and the account did not become
    /// a correspondent; the stored list, with the revocation it taught, stays.
    #[error("the recipient has no active device")]
    NoActiveDevice,
    /// The node connection failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The seed was already shown once (spec section 3.5).
    #[error(transparent)]
    SeedAlreadyDisplayed(AlreadyDisplayedCause),
    /// The seed cannot be confirmed before it was displayed.
    #[error(transparent)]
    SeedConfirmation(ConfirmCause),
    /// This device's own key is on standby (a larger key holds its device id,
    /// ADR 0011 section 2.6, merge list, point 4): it links no device and revokes no other
    /// device; it may revoke its own key and link again.
    #[error("this device is on standby: it may only revoke its own key")]
    OwnKeyStandby,
    /// The seed sealed in this profile could not be opened to name its
    /// account (a key file that is not the profile's, or a database that does
    /// not decode). No detail: it could name a secret path of the unlock.
    #[error("the seed of this profile could not be opened")]
    SeedUnreadable,
    /// The first records of this account were already signed in this run: the
    /// creation witness of the confirmed seed signs one set (ADR 0014 section
    /// 2.13). Nothing was signed or sent by the refused publication.
    #[error("the first records of this account were already signed in this run")]
    FirstRecordsAlreadySigned,
    /// The profile keeps no first records to send again: its first records were
    /// never signed, are confirmed already, or the profile was made by a
    /// recovery or a linking (ADR 0014 section 2.9.1). Nothing was sent.
    #[error("the profile keeps no first records to send again")]
    FirstRecordsNotKept,
    /// The kept first records do not match this profile: a record does not verify
    /// for the account and device, the batch is not signed for the kept node, or
    /// a private prekey it names is not held (ADR 0014 section 2.9.1). Also a
    /// kept publication that does not decode. Nothing was sent.
    #[error("the kept first records do not match this profile; nothing was sent")]
    KeptFirstRecordsDoNotMatch,
    /// This device was removed from the account (the own key is revoked in
    /// the observed set, ADR 0027 section 2.4): it signs no `DeviceList` and
    /// sends nothing for the account. It keeps its data and can link again
    /// from a remaining device.
    #[error("this device was removed from the account")]
    OwnDeviceRemoved,
    /// A served `DeviceList` was fetched for another account than the one its
    /// exit names: the list of one account never
    /// leaves as another's.
    #[error("the served device list is not of the account it is read for")]
    ServedListOfAnotherAccount,
    /// The `DeviceList` of the own account was read as a contact's: an own
    /// list goes through the observation step (ADR 0027 section 2.2).
    #[error("the own device list cannot be read as a contact's")]
    OwnListAsContactList,
    /// The observation exit of a served `DeviceList` was given an account, or
    /// account keys, that are not the profile's own (ADR 0027 section 2.2:
    /// the step runs on the profile's own list, under its own keys); nothing
    /// was observed and no bytes left.
    #[error("the observation of a served device list was asked for another account")]
    ObservationOfAnotherAccount,
    /// The node accepted the first records but does not serve them back.
    #[error("the node does not serve back the records that were published")]
    NotServedBack,
    /// The wait between two reads of the own mailbox is below the protocol
    /// floor (spec section 4.5, "Reading the own mailbox"); nothing was read.
    #[error("the receive poll interval is below the floor of {} ms", minimum.as_millis())]
    PollIntervalBelowFloor {
        /// The floor, [`crate::messenger::MIN_RECEIVE_POLL_INTERVAL`].
        minimum: Duration,
    },
    /// No message arrived within the time limit.
    #[error("no message arrived in time")]
    NothingReceived,
    /// A linking-only read of the own mailbox
    /// ([`crate::messenger::Receiver::poll_linking`]) got a full answer (the node
    /// ends an answer at 64 blobs or 1 MiB, spec section 3.8.8, "Paging a capped
    /// answer") in which the linking handler took no blob. The reply of the new
    /// device may sit behind the blobs that read leaves alone, and only a confirm
    /// advances the page, so the read cannot tell. Nothing was confirmed or lost:
    /// read the mailbox with [`crate::messenger::Receiver::receive`] and link
    /// again.
    #[error("the own mailbox holds more unread messages than one read returns")]
    OwnMailboxPageFull,
    /// The linking handler took a blob of the own mailbox and the reply broke
    /// the strict reader: the linking is over (rule A1 of ADR 0025 section
    /// 2.8.4; the blob is not handed on to the normal handler).
    #[error(transparent)]
    Linking(#[from] LinkingError),
    /// A grant-only message was asked for and no write grant may go to the
    /// device (ADR 0021 section 2.5). Nothing was sealed and no session state
    /// moved.
    #[error("no write grant may go to this device")]
    GrantNotSent(#[source] GrantRefusal),
    /// The user verified this contact and its identity has changed since
    /// (spec section 3.2, "Verification"): a record signed by its identity key
    /// carries another post-quantum key. Nothing was sealed or sent; the send
    /// stays blocked until the user reconfirms the safety number. It carries no
    /// digit, key or account. The same error holds back a text kept until its keys
    /// arrive when the identity of its contact, verified or not, is marked changed
    /// at the moment it would be sealed.
    #[error("the identity of this verified contact changed; reconfirm its safety number to send")]
    VerifiedIdentityChanged,
    /// The identity of this account is marked changed (a record signed by its identity key
    /// carries another post-quantum key) and the user never accepted the account, so it does not
    /// become an accepted correspondent: no request is accepted, no first message is sent and no
    /// contact is added. Nothing was sealed or sent; the account stays as it was held, and an
    /// open message request still waits. The user compares the safety number of the account,
    /// reconfirms it, and does the action again. It carries no digit, key or account.
    #[error(
        "the identity of this account changed before you accepted it; compare its safety number \
         with the person over a channel you trust, then reconfirm it and try again"
    )]
    ChangedIdentityNotAccepted,
    /// A send accepted the message request of the account and then committed no copy of its text:
    /// the account is an accepted correspondent and the texts of the request are in the chat
    /// history, but the text of the send is nowhere. The value says why, and how many texts of the
    /// request were deleted. The user sends again; there is no request to accept any more.
    #[error("the message request was accepted, but the message was not sent")]
    RequestAcceptedNotSent(#[source] Box<AcceptedNotSent>),
    /// The custody ledger of the one-time prekeys is damaged: the stored bytes
    /// do not decode, or do not encode back to themselves. It carries no key or
    /// id. The profile records are left as they were.
    #[error("the custody ledger of the one-time prekeys is malformed")]
    CustodyLedgerMalformed,
    /// The record of the node of the account is damaged: the stored bytes are
    /// not exactly what the SDK writes. It carries no address. Nothing is rewritten over it.
    #[error("the record of the node of the account is malformed")]
    NodeAddressMalformed,
    /// The own profile the caller gave was refused before any signature: a picture that is not a
    /// simple lossy WebP of its slot's exact size (or that carries `EXIF`, `ICCP` or `XMP`), a name
    /// or bio over its cap or with a forbidden character. Nothing was signed, kept or sent.
    #[error("the profile was refused before it was signed")]
    ProfileRefused(#[source] ProfileRecordCause),
    /// Another device of this account published a higher version of the profile than the one this
    /// device held. The served profile was verified with the own keys and is held now; the edit
    /// was not published, and the caller applies it again on top of the held profile.
    #[error("another device published a newer profile; it is held now, apply the edit again")]
    ProfileStale,
    /// The directory node does not know this account (`UNKNOWN_ACCOUNT`): publish the identity
    /// records first. Not retried.
    #[error("the node does not know this account")]
    ProfileAccountUnknown,
    /// A contact profile was asked for an account this profile holds no contact for: the keys a
    /// profile is checked against are the ones the contact record pins, so there are none. Also the
    /// end of a send, a resend or a confirmation of senders whose contact was deleted while the
    /// call waited for records of that account.
    #[error("no contact is held for this account")]
    ProfileNotAContact,
    /// A contact was to be deleted for an account the profile holds no contact of: it was never
    /// added, or it was deleted already and only its tombstone is left. Nothing was changed.
    #[error("the profile holds no contact for this account")]
    UnknownContact,
    /// An own device was named by a key that the own device list of this profile does not show.
    /// Nothing was changed.
    #[error("the own device list shows no device with this key")]
    UnknownOwnDevice,
    /// A text was not kept in the profile: nothing was stored.
    #[error(transparent)]
    NotKept(#[from] NotKept),
    /// A call that names an unsent text changed nothing.
    #[error(transparent)]
    UnsentRefused(#[from] UnsentRefused),
}

/// Why a text was not kept in the profile ([`SdkError::NotKept`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotKept {
    /// The user did not accept the account as a correspondent: a contact that was only confirmed,
    /// or a stranger with an open message request.
    #[error("the account is not an accepted correspondent")]
    NotAccepted,
    /// This device has no inbox in the network that a node is known to have held, so nothing would
    /// send the text.
    #[error("this device has no inbox in the network yet")]
    NoInbox,
    /// The identity of this contact is marked changed and the user never verified it. A send goes
    /// with a warning; a kept text would go later with none.
    #[error("the identity of this contact changed; the text cannot wait to be sent")]
    IdentityChanged,
}

/// Why a call that names an unsent text by its row changed nothing
/// ([`SdkError::UnsentRefused`]). It says nothing about the text or its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three answers a named row can have besides being an unsent text of the account; a front end decides what each one shows"
)]
pub enum UnsentRefused {
    /// The profile has no unsent text of this row: it was sent or kept already, it was deleted, with
    /// its conversation for example, or it was never one.
    #[error("there is no unsent text of this row")]
    NotThere,
    /// The unsent text of this row belongs to another account.
    #[error("the unsent text belongs to another account")]
    OtherAccount,
    /// The row is a sent message already, so the text is not stored a second time.
    #[error("the text is a sent message already")]
    AlreadyStored,
}

/// Why a send that accepted a message request committed no copy of its text
/// ([`SdkError::RequestAcceptedNotSent`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no copy of the message was made")]
pub struct AcceptedNotSent {
    pub(crate) request_texts_deleted: usize,
    #[source]
    pub(crate) reason: SdkError,
}

impl AcceptedNotSent {
    /// How many texts of the message request were deleted, as in
    /// [`SendReport::request_texts_deleted`](crate::messenger::SendReport::request_texts_deleted).
    #[must_use]
    pub const fn request_texts_deleted(&self) -> usize {
        self.request_texts_deleted
    }

    /// Why no copy was committed: the error of the first device that failed.
    #[must_use]
    pub const fn reason(&self) -> &SdkError {
        &self.reason
    }
}

from_lower!(SdkError {
    CoreError => Core(CoreCause),
    CryptoError => Crypto(CryptoCause),
    MailboxRegistrationError => Registration(RegistrationCause),
    RecordError => PeerRecord(RecordCause),
    DirectoryError => PeerBundle(PeerBundleCause),
    AlreadyDisplayed => SeedAlreadyDisplayed(AlreadyDisplayedCause),
    ConfirmError => SeedConfirmation(ConfirmCause),
});

/// A store failure as the SDK error, except the one a contact delete answers for an account
/// that holds no contact, [`SdkError::UnknownContact`], and the one of work in a network this device
/// does not use, [`SdkError::NetworkNotInUse`]: neither is a failure of the store.
impl From<StoreError> for SdkError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Contact(ContactError::ContactUnknown) => Self::UnknownContact,
            StoreError::Mailbox(MailboxError::NetworkNotInUse) => Self::NetworkNotInUse,
            other => Self::Store(StoreCause(other)),
        }
    }
}

/// Why a verify or a reconfirm of a contact did not change its trust state
/// (spec section 3.2, "Verification"; flow F09). No variant carries a digit of
/// the typed number, a key or an account.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TrustError {
    /// The profile holds no contact for the account: a number is compared with
    /// the keys the profile pinned, so there is nothing to compare with.
    #[error("the profile holds no contact for this account")]
    NotAContact,
    /// The typed number is not the safety number of this account and the
    /// contact. Nothing was written.
    #[error("the typed number is not the safety number of this contact")]
    NumberMismatch,
    /// The contact is marked changed: only a reconfirm clears the mark, never a
    /// verify (an explicit intent about a changed identity is its own command).
    #[error("the identity of this contact changed; reconfirm it instead of verifying it")]
    ReconfirmRequired,
    /// A reconfirm of a contact that is not marked changed: there is nothing to
    /// reconfirm.
    #[error("the identity of this contact is not marked as changed")]
    NotChanged,
    /// The trust state of the contact changed between the read and the write
    /// (another handle marked or verified it): nothing was written and the mark
    /// is kept. Read the state again and decide again.
    #[error("the trust state of this contact changed meanwhile; try again")]
    Retry,
    /// The contact or the trust record could not be read, or the safety number
    /// could not be derived.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

/// Why the delete of a message request did not remove it (ADR 0021 section 2.7). No variant
/// carries an account, a name or a text. Nothing was removed in any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeleteRequestError {
    /// The profile holds no request for the account: it never sent a first message, it was
    /// accepted or deleted already, or only a held contact is left.
    #[error("the profile holds no message request for this account")]
    NotARequest,
    /// The account is an accepted correspondent: only a request is deleted by this call, and a
    /// contact is deleted by its own call.
    #[error("the account of the message request was accepted")]
    Accepted,
    /// A record of the request does not read back, so it cannot be removed whole: its contact or
    /// its history counter.
    #[error("the message request does not read back")]
    Unreadable,
    /// The history counter of another conversation does not read back, and every removal reads all
    /// of them: the stored history is damaged, and the same call fails until that is repaired.
    #[error("the stored history of the profile does not read back")]
    HistoryUnreadable,
    /// The database failed.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

impl SdkError {
    /// Whether no later step of the same work can succeed: this device was removed from its
    /// account, or the use of the network the work began in ended.
    pub(crate) const fn ends_the_work(&self) -> bool {
        matches!(self, Self::OwnDeviceRemoved | Self::NetworkNotInUse)
    }

    /// Whether a node refused with the one answer it gives for a stale grant, a mailbox it does
    /// not hold and a bad proof (ADR 0021 section 2.3): the `DENIED` that starts the recovery of
    /// a `Put`.
    pub(crate) const fn is_denied(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportError::Rejected(ErrorCode::Denied))
        )
    }

    /// The error of signing an own list (`pigeon_core::own_list::sign_own_list`):
    /// a record that cannot be built is the own record's fault. Maps only; it
    /// signs nothing.
    pub(crate) fn from_join_signing(error: CoreError) -> Self {
        match error {
            CoreError::Record(record) => Self::OwnRecordInvalid(RecordCause(record)),
            other => Self::Core(CoreCause(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_of_the_lower_rule_becomes_the_refusal_of_the_same_name_and_text() {
        for refusal in [
            CoreGrantRefusal::NotACorrespondent,
            CoreGrantRefusal::NoOwnMailbox,
            CoreGrantRefusal::NoMailboxNode,
            CoreGrantRefusal::NetworkNotListed,
        ] {
            let mirrored = GrantRefusal::from_core(refusal);
            assert_eq!(format!("{mirrored:?}"), format!("{refusal:?}"));
            assert_eq!(mirrored.to_string(), refusal.to_string());
        }
    }

    #[test]
    fn only_the_denied_answer_of_a_node_is_denied() {
        let rejected = |code| SdkError::Transport(TransportError::Rejected(code));
        assert!(rejected(ErrorCode::Denied).is_denied());
        assert!(!rejected(ErrorCode::Invalid).is_denied());
        assert!(!rejected(ErrorCode::QuotaExceeded).is_denied());
        assert!(!SdkError::OwnDeviceRemoved.is_denied());
    }

    /// What the rotation passes over and what it waits for (`is_refusal`): a
    /// refusal of the request, or a failure of the node, the wire or the own
    /// clock.
    #[test]
    fn a_refusal_of_the_request_is_a_refusal_and_a_failure_of_the_node_or_the_clock_is_not() {
        let refusals = [
            TransportError::Rejected(ErrorCode::Denied),
            TransportError::Rejected(ErrorCode::QuotaExceeded),
            TransportError::Rejected(ErrorCode::Invalid),
            TransportError::DirectoryRefused {
                code: DirectoryErrorCode::NotFound,
                current: None,
            },
        ];
        let failures = [
            TransportError::Rejected(ErrorCode::Internal),
            TransportError::DirectoryRefused {
                code: DirectoryErrorCode::Internal,
                current: None,
            },
            TransportError::TimestampRefused { node_time_ms: 1 },
            TransportError::connect(std::io::Error::other("no route")),
            TransportError::request(std::io::Error::other("the stream ended")),
            TransportError::TimedOut,
            TransportError::UnexpectedResponse,
        ];
        assert!(refusals.iter().all(is_refusal));
        assert!(!failures.iter().any(is_refusal));
        assert!(!refusals.iter().any(is_silence));
        assert!(failures.iter().all(is_silence));
    }

    #[test]
    fn a_served_second_record_is_named_by_its_kind() {
        let error = SdkError::PeerEquivocation {
            kind: RecordKind::DeviceList,
        };
        assert_eq!(
            error.to_string(),
            "the node served another DeviceList signed for the version already held"
        );
    }

    /// An error that wraps a cause names only its own level in its `Display`
    /// and keeps the cause as its `source`, so a chain printer shows it once.
    #[test]
    fn an_error_that_wraps_a_cause_names_itself_and_leaves_the_cause_to_the_source() {
        use std::error::Error as _;

        let table = [
            (
                "an own record that does not verify",
                SdkError::OwnRecordInvalid(RecordCause(RecordError::WrongAccount)),
                "a record of this account's own does not verify",
                RecordError::WrongAccount.to_string(),
            ),
            (
                "a grant that may not go",
                SdkError::GrantNotSent(GrantRefusal::NoOwnMailbox),
                "no write grant may go to this device",
                GrantRefusal::NoOwnMailbox.to_string(),
            ),
        ];
        for (case, error, display, cause) in table {
            assert_eq!(error.to_string(), display, "{case}");
            assert_eq!(
                error.source().map(ToString::to_string),
                Some(cause),
                "{case}"
            );
        }
    }
}
