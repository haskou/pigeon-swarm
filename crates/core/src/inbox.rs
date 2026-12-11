// SPDX-License-Identifier: AGPL-3.0-only
//! The receiving side: open the blobs that arrive in the mailbox with the prekeys the device
//! published. One inbox serves one device.
//!
//! The inbox only borrows the held private prekeys: a first message that does not open (garbled,
//! replayed, forged, badly padded) leaves the set whole, and so does one that opens. After a fresh
//! accept the caller removes the spent one-time prekey ([`Inbox::remove_spent_one_time_prekey`])
//! and reseals the set it reads back ([`Inbox::held_prekeys`]). The inbox keeps no record of spent
//! one-time ids; the caller's remove-then-reseal step enforces single use.
//! There is one way to open, device-bound (decision S2; ADR 0011 section 2.6, V5): **every**
//! `PreKeySignalMessage` goes through [`Inbox::begin_first_message`] and
//! `PendingFirstMessage::bind`, and [`BoundMessage::commit`] stores its session in the caller's
//! transaction; any other message goes through [`Inbox::open_established`]. The payload is one
//! payload envelope ([`crate::payload`]) with no raw fallback; a write grant is held apart with the
//! provenance of its session ([`OpenOutcome::take_write_grant`]). The inbox keeps no session in
//! memory (ADR 0011 section 2.6, R1, R2). Notes: ADR 0011 section 2.6.7, `inbox.rs`.

use std::{fmt, sync::Arc};

use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    identity::IdentityPublicKey,
    prekeys::PrivatePrekeys,
    session::{
        self, Session,
        peer::SessionPeer,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordError, SessionRecordStore},
    },
    write_grant::ReceivedWriteGrant,
};
use zeroize::Zeroizing;

use crate::{
    account::Account,
    envelope::Envelope,
    error::CoreError,
    outbox::MessageId,
    padding,
    payload::{BlobSource, OpenedPayload, OwnGrantBatch, PayloadOrigin},
};

mod first_message;
pub mod intro_answers;
pub mod route;

pub use self::first_message::{BoundMessage, PendingFirstMessage, ReceivingDevice};

/// What a mailbox blob claims about its sender, before anything is decrypted.
///
/// Both fields are claims: the caller looks the account up (the sender's
/// verified `DeviceList`, `active_device`) and hands the resulting
/// `RemoteDevice`, with the verified keys of its account, to
/// [`PendingFirstMessage::bind`], which refuses a blob that does not match it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimedSender {
    /// The account the envelope names: its identity key and its claimed
    /// `pq_key_hash` together (`ClaimedPqKeyHash::claimed_account`). A lookup
    /// key, never a proof.
    pub account_id: AccountId,
    /// The classical identity key the envelope carries, as decoded from its
    /// canonical form. Public data, a claim until the message binds. A caller
    /// that tests "is this the own account" never tests this key alone: one
    /// classical key belongs to many accounts (`AccountId` v2), so only
    /// `account_id` names an account.
    pub identity_key: IdentityPublicKey,
    /// The device id the envelope names.
    pub device_id: DeviceId,
}

/// What an open produced: the plaintext and the one-time prekey it spent.
///
/// `spent_one_time_prekey` comes from what the inbox actually did, never from
/// a claim on the wire. It is `Some(id)` only when this open started a session
/// (a fresh accept that succeeded) and the first message named a one-time
/// prekey; the id is read from the message that fresh accept used. It is
/// `None` when an established session decrypted the blob, because such a blob
/// (message 2 before the first reply) still carries the first-message wrapper
/// whose prekey id is unauthenticated, and when the fresh accept used no
/// one-time prekey. The caller removes the prekey with
/// [`Inbox::remove_spent_one_time_prekey`] only on `Some`. `None` does not
/// prove that libsignal consumed no prekey inside an established session; it
/// only says that this open was not a fresh accept.
///
/// The open reads the payload envelope: `plaintext` is its text entry (empty
/// for a control message, [`OpenOutcome::is_control`]), and a write grant it
/// carried is held apart until [`OpenOutcome::take_write_grant`].
///
/// No `Clone` or `Serialize`; `Debug` is written by hand and leaves the
/// plaintext and the grant out, because they are message content and a key.
pub struct OpenOutcome {
    /// The decrypted payload with its padding removed (the text entry of its
    /// envelope), wiped on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The id of the one-time prekey a fresh accept spent, if any.
    pub spent_one_time_prekey: Option<u32>,
    /// What the open read beside the text.
    bound: BoundPayload,
}

/// What a device-bound open read beside the text.
struct BoundPayload {
    /// The message had no text entry: a control message.
    control: bool,
    /// The message id of the text; a text never comes without one.
    message_id: Option<MessageId>,
    /// The sender time of the text in milliseconds; a text never comes without
    /// one.
    sender_time_ms: Option<u64>,
    /// The id of the copy the message acknowledges, if it carried an
    /// acknowledgement.
    delivery_ack: Option<MessageId>,
    /// The write grant the envelope carried, not yet taken.
    grant: Option<ReceivedWriteGrant>,
    /// The own-device grant batch the envelope carried, not yet taken.
    own_batch: Option<OwnGrantBatch>,
    /// The provenance of the session record the message was opened on, as it
    /// was committed.
    provenance: SessionProvenance,
}

impl ClaimedSender {
    /// What `envelope` claims: the account its identity key and claim name
    /// together, and its device id. One 86-byte hash, nothing verified.
    fn of(envelope: &Envelope) -> Self {
        Self {
            account_id: envelope
                .sender_claim
                .claimed_account(&envelope.sender_identity),
            identity_key: envelope.sender_identity,
            device_id: envelope.sender_device,
        }
    }
}

impl OpenOutcome {
    /// The outcome of an open of `payload` on a session of `provenance`.
    fn bound(
        payload: OpenedPayload,
        spent_one_time_prekey: Option<u32>,
        provenance: SessionProvenance,
    ) -> Self {
        let parts = payload.into_parts();
        let control = parts.text.is_none();
        Self {
            plaintext: parts.text.unwrap_or_else(|| Zeroizing::new(Vec::new())),
            spent_one_time_prekey,
            bound: BoundPayload {
                control,
                message_id: parts.message_id,
                sender_time_ms: parts.sender_time_ms,
                delivery_ack: parts.delivery_ack,
                grant: parts.grant,
                own_batch: parts.own_batch,
                provenance,
            },
        }
    }

    /// Whether the message was a control message: a device-bound envelope with
    /// no text entry, which no history, user interface or event may show.
    #[must_use]
    pub const fn is_control(&self) -> bool {
        self.bound.control
    }

    /// The provenance of the session record the message was opened on, as the
    /// open committed it.
    #[must_use]
    pub const fn provenance(&self) -> SessionProvenance {
        self.bound.provenance
    }

    /// The message id of the text (ADR 0021 section 2.6.2): `Some` exactly
    /// when the message has a text, which the envelope rule ties to one id.
    #[must_use]
    pub const fn message_id(&self) -> Option<&MessageId> {
        self.bound.message_id.as_ref()
    }

    /// The time the sender sent the text, in milliseconds since 1970 UTC
    /// (ADR 0021 section 2.6.2): `Some` exactly when the message has a text,
    /// which the envelope rule ties to one time. Session-authenticated data of
    /// the sender, not range-checked here; never to be logged.
    #[must_use]
    pub const fn sender_time_ms(&self) -> Option<u64> {
        self.bound.sender_time_ms
    }

    /// The id of the copy this message acknowledges, if it carried an
    /// acknowledgement. Session data of the sender: the caller decides which
    /// copy, if any, it may end.
    #[must_use]
    pub const fn delivery_ack(&self) -> Option<&MessageId> {
        self.bound.delivery_ack.as_ref()
    }

    /// Takes the write grant the message carried, once. Whether it may be
    /// stored is the caller's decision (ADR 0021 section 2.5); a grant that is
    /// not taken is wiped with the outcome.
    pub fn take_write_grant(&mut self) -> Option<ReceivedWriteGrant> {
        self.bound.grant.take()
    }

    /// Takes the own-device grant batch the message carried, once (spec section
    /// 3.8.11). Only a message from a device of the opening account carries one
    /// (the kind rule, checked before the open committed anything); whether an
    /// entry may be kept is the caller's decision.
    pub fn take_own_grant_batch(&mut self) -> Option<OwnGrantBatch> {
        self.bound.own_batch.take()
    }
}

impl fmt::Debug for OpenOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenOutcome")
            .field("spent_one_time_prekey", &self.spent_one_time_prekey)
            .field("control", &self.is_control())
            .finish_non_exhaustive()
    }
}

/// The prekeys still waiting for a first message, and the clock the sessions
/// opened on them read.
///
/// No `Debug`, `Clone` or `Serialize`: it holds the private prekeys.
pub struct Inbox {
    /// The held set. Never moved out by an open: see the module documentation.
    prekeys: PrivatePrekeys,
    clock: Arc<dyn Clock>,
}

impl Inbox {
    /// An inbox that accepts first messages with `prekeys`, the private halves
    /// of the bundle the device published in the directory (the profile keeps
    /// them sealed). It is meant for [`Inbox::begin_first_message`].
    #[must_use]
    pub fn with_prekeys(prekeys: PrivatePrekeys, clock: Arc<dyn Clock>) -> Self {
        Self { prekeys, clock }
    }

    /// The prekeys the inbox still holds, for the caller to reseal after a
    /// first message was opened. A borrow of what [`PrivatePrekeys`] already
    /// is: no key leaves it.
    #[must_use]
    pub const fn held_prekeys(&self) -> &PrivatePrekeys {
        &self.prekeys
    }

    /// Drops the private half of the one-time prekey `id` from the held set and
    /// returns whether one was held. Call it only with the id an open reported
    /// in [`OpenOutcome::spent_one_time_prekey`] (a fresh accept that
    /// succeeded), never with an id read from a blob; `false` means the prekey
    /// was already spent.
    pub fn remove_spent_one_time_prekey(&mut self, id: u32) -> bool {
        self.prekeys.remove_one_time_prekey(id)
    }

    /// Reads who the blob claims to come from, without decrypting it.
    ///
    /// The caller looks the account up (its held `DeviceList`) and passes the
    /// holder of the device id to [`Inbox::begin_first_message`] or
    /// [`Inbox::open_established`].
    ///
    /// # Errors
    /// [`CoreError::Envelope`] when the blob is not a valid envelope.
    pub fn peek_sender(blob: &[u8]) -> Result<ClaimedSender, CoreError> {
        Ok(ClaimedSender::of(&Envelope::decode(blob)?))
    }

    /// Whether the blob carries a session-starting message (a
    /// `PreKeySignalMessage`), read without decrypting. The caller routes on it
    /// (see the module documentation).
    ///
    /// # Errors
    /// [`CoreError::Envelope`] when the blob is not a valid envelope;
    /// [`CoreError::Crypto`] when the ciphertext does not parse or is too large.
    pub fn starts_session(blob: &[u8]) -> Result<bool, CoreError> {
        let envelope = Envelope::decode(blob)?;
        Ok(session::starts_session(&envelope.ciphertext)?)
    }

    /// Opens a message that is not a first message, on the stored record that a
    /// bound first message made with `sender`, a device of the sender's
    /// verified `DeviceList` with the verified keys of its account. The
    /// account the envelope's identity key and claim name must be `sender`'s
    /// account, and its device id `sender`'s device id. It cannot start a
    /// session: a `PreKeySignalMessage` is refused here
    /// ([`pigeon_crypto::error::CryptoError::BindingRequired`]) and goes through
    /// [`Inbox::begin_first_message`].
    ///
    /// The record is read from `store`, decrypted on, and written back with the
    /// advanced ratchet **before** the plaintext is returned, with the
    /// compare-and-swap of `Session::commit_record`: `store` holds the caller's
    /// open transaction, so the read and the write are one step. A message that
    /// does not open, or whose padding is wrong, leaves the stored record as it
    /// was.
    ///
    /// # Errors
    /// [`CoreError::SenderMismatch`] when the envelope names another account
    /// (also the right identity key with a foreign claim) or device id than
    /// `sender`; [`CoreError::NoSession`] when `store` holds no
    /// record of `sender`, or one the import refuses (such a row counts as no
    /// record, ADR 0011 section 2.6, R2); [`CoreError::Crypto`] for a message
    /// that does not authenticate, a replay or a `PreKeySignalMessage`;
    /// [`CoreError::Padding`] for a plaintext that is not padded in the size
    /// `source` requires;
    /// [`CoreError::PayloadEnvelope`] and [`CoreError::WriteGrant`] for a
    /// payload that is not one canonical envelope, breaks the kind rule or whose
    /// grant body is not exactly one record (the record is not advanced);
    /// [`CoreError::SessionRecord`] when the store fails or the record moved.
    pub fn open_established(
        &self,
        account: &Account,
        blob: &[u8],
        sender: &SessionPeer,
        store: &mut dyn SessionRecordStore,
        source: BlobSource,
    ) -> Result<OpenOutcome, CoreError> {
        let envelope = Envelope::decode(blob)?;
        let claimed = ClaimedSender::of(&envelope);
        if claimed.account_id != *sender.device().account_id()
            || claimed.device_id != sender.device().device_id()
        {
            return Err(CoreError::SenderMismatch);
        }
        let record = store
            .read_record(&SessionRecordAddress::of(sender.device())?)
            .map_err(|_| SessionRecordError::StoreFailed)?
            .ok_or(CoreError::NoSession)?;
        let mut session = match Session::import_record(
            &account.identity()?,
            account.keys()?,
            account.device_id(),
            account.registration_id(),
            sender,
            record,
            Arc::clone(&self.clock),
        ) {
            Ok(session) => session,
            Err(SessionRecordError::Refused) => return Err(CoreError::NoSession),
            Err(other) => return Err(other.into()),
        };
        let padded = session.decrypt(&envelope.ciphertext)?;
        let unpadded = match source {
            BlobSource::Mailbox => padding::unpad_ratchet(&padded)?,
            BlobSource::IntroQueue => padding::unpad_ratchet_intro(&padded)?,
        };
        let origin = PayloadOrigin::of(&claimed.account_id, &account.account_id()?);
        let payload = OpenedPayload::read(unpadded, origin)?;
        let provenance = session.provenance();
        session.commit_record(store)?;
        Ok(OpenOutcome::bound(payload, None, provenance))
    }
}

#[cfg(test)]
mod tests;
