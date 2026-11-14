// SPDX-License-Identifier: AGPL-3.0-only
//! The receiving side: publish prekeys, then open the blobs that arrive in the
//! mailbox.
//!
//! One inbox serves one device. The first message from a sender completes the
//! key agreement with the held private prekeys. The inbox only borrows them: a
//! first message that does not open (garbled, replayed, forged, badly padded)
//! leaves the set whole, and so does one that opens. A one-time prekey starts
//! one session, so after a fresh accept the caller removes the spent one
//! ([`Inbox::remove_spent_one_time_prekey`]) and reseals the set it reads back
//! with [`Inbox::held_prekeys`] (PS-433).
//!
//! Interim limit, until PS-433 lands: the inbox keeps no record of spent
//! one-time prekeys. Until the caller removes the spent one, a second sender
//! whose first message names the same one-time id also opens. The inbox does
//! not enforce single use; the caller's remove-then-reseal step does.
//!
//! Two ways to open, side by side until the removal slice of PS-438:
//! [`Inbox::open`] names the sender by account and device id only (envelope v1,
//! no binding, sessions in memory); the device-bound path binds the session to
//! the device key of the sender's `DeviceList` (decision S2) and is split by the
//! kind of message (ADR 0011 section 2.6, V5):
//!
//! - [`Inbox::starts_session`] tells a `PreKeySignalMessage` from any other
//!   message without decrypting. **Every** `PreKeySignalMessage`, also from a
//!   contact the device already holds, goes through [`Inbox::begin_first_message`]
//!   and `PendingFirstMessage::bind`, and its session is stored by
//!   [`BoundMessage::commit`] in the transaction of the caller (PS-484).
//! - Any other message goes through [`Inbox::open_established`], on the stored
//!   record a bound first message made.
//!
//! The device-bound path reads every unpadded payload as one payload envelope
//! ([`crate::payload`]), with no fallback to a raw payload: the text goes to
//! [`OpenOutcome::plaintext`] and a write grant is held apart, with the
//! provenance of the session it came on, for the caller that decides whether it
//! may be stored ([`OpenOutcome::take_write_grant`]). The account-only path
//! reads the raw payload as before.
//!
//! **The inbox keeps no device-bound session in memory** (PS-484): the sessions
//! table behind a [`SessionRecordStore`] is the only copy, so a restart loses
//! nothing and no second copy can disagree with the record or its provenance
//! byte (ADR 0011 section 2.6, R1, R2).

use std::{collections::HashMap, fmt, sync::Arc};

use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    identity_records::device_list::RemoteDevice,
    prekeys::{PrivatePrekeys, PublicBundle, generate_prekeys_with_registration_id},
    session::{
        self, Session, first_message_one_time_prekey_id,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordError, SessionRecordStore},
    },
    write_grant::ReceivedWriteGrant,
};
use zeroize::Zeroizing;

use crate::{
    account::Account, envelope::Envelope, error::CoreError, padding, payload::OpenedPayload,
};

mod first_message;

pub use self::first_message::{BoundMessage, PendingFirstMessage};

/// What a mailbox blob claims about its sender, before anything is decrypted.
///
/// Both fields are claims: the caller looks the account up (the sender's
/// verified `DeviceList`, `active_device`) and hands the resulting
/// [`RemoteDevice`] to [`PendingFirstMessage::bind`], which refuses a blob that
/// does not match it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimedSender {
    /// The account the envelope names (the hash of its identity key).
    pub account_id: AccountId,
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
/// A device-bound open also reads the payload envelope: `plaintext` is its
/// text entry (empty for a control message, [`OpenOutcome::is_control`]), and a
/// write grant it carried is held apart until [`OpenOutcome::take_write_grant`].
///
/// No `Clone` or `Serialize`; `Debug` is written by hand and leaves the
/// plaintext and the grant out, because they are message content and a key.
pub struct OpenOutcome {
    /// The decrypted payload with its padding removed (device-bound: the text
    /// entry of its envelope), wiped on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The id of the one-time prekey a fresh accept spent, if any.
    pub spent_one_time_prekey: Option<u32>,
    /// What a device-bound open read beside the text; `None` on the
    /// account-only path.
    bound: Option<BoundPayload>,
}

/// What a device-bound open read beside the text.
struct BoundPayload {
    /// The message had no text entry: a control message.
    control: bool,
    /// The write grant the envelope carried, not yet taken.
    grant: Option<ReceivedWriteGrant>,
    /// The provenance of the session record the message was opened on, as it
    /// was committed.
    provenance: SessionProvenance,
}

impl OpenOutcome {
    /// The outcome of an account-only open: the raw payload.
    const fn raw(plaintext: Zeroizing<Vec<u8>>, spent_one_time_prekey: Option<u32>) -> Self {
        Self {
            plaintext,
            spent_one_time_prekey,
            bound: None,
        }
    }

    /// The outcome of a device-bound open of `payload` on a session of
    /// `provenance`.
    fn bound(
        payload: OpenedPayload,
        spent_one_time_prekey: Option<u32>,
        provenance: SessionProvenance,
    ) -> Self {
        let (text, grant) = payload.into_parts();
        let control = text.is_none();
        Self {
            plaintext: text.unwrap_or_else(|| Zeroizing::new(Vec::new())),
            spent_one_time_prekey,
            bound: Some(BoundPayload {
                control,
                grant,
                provenance,
            }),
        }
    }

    /// Whether the message was a control message: a device-bound envelope with
    /// no text entry, which no history, user interface or event may show.
    #[must_use]
    pub fn is_control(&self) -> bool {
        self.bound.as_ref().is_some_and(|bound| bound.control)
    }

    /// The provenance of the session record a device-bound message was opened
    /// on, as the open committed it; `None` on the account-only path.
    #[must_use]
    pub fn provenance(&self) -> Option<SessionProvenance> {
        self.bound.as_ref().map(|bound| bound.provenance)
    }

    /// Takes the write grant the message carried, once. Whether it may be
    /// stored is the caller's decision (ADR 0021 section 2.5); a grant that is
    /// not taken is wiped with the outcome.
    pub fn take_write_grant(&mut self) -> Option<ReceivedWriteGrant> {
        self.bound.as_mut().and_then(|bound| bound.grant.take())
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

/// Sessions with the senders that wrote to this device, plus the prekeys still
/// waiting for a first message.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct Inbox {
    /// The held set. Never moved out by an open: see the module documentation.
    prekeys: PrivatePrekeys,
    /// The account-only sessions (envelope v1), in memory until the removal
    /// slice of PS-438. Device-bound sessions are not kept here.
    sessions: HashMap<(AccountId, DeviceId), Session>,
    clock: Arc<dyn Clock>,
}

impl Inbox {
    /// Generates the prekeys of `account`'s device.
    ///
    /// Returns the inbox, which keeps the private halves, and the public bundle
    /// to put on a contact card.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] if the keys cannot be generated.
    pub fn publish(
        account: &Account,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, PublicBundle), CoreError> {
        let (bundle, prekeys) = generate_prekeys_with_registration_id(
            &account.identity()?,
            account.device_id(),
            account.registration_id(),
            clock.as_ref(),
        )?;
        let inbox = Self {
            prekeys,
            sessions: HashMap::new(),
            clock,
        };
        Ok((inbox, bundle))
    }

    /// An inbox that accepts first messages with `prekeys`, the private halves
    /// of the bundle the device published in the directory (the profile keeps
    /// them sealed). It is meant for [`Inbox::begin_first_message`].
    #[must_use]
    pub fn with_prekeys(prekeys: PrivatePrekeys, clock: Arc<dyn Clock>) -> Self {
        Self {
            prekeys,
            sessions: HashMap::new(),
            clock,
        }
    }

    /// The prekeys the inbox still holds, for the caller to reseal after a
    /// first message was opened (PS-433). A borrow of what [`PrivatePrekeys`]
    /// already is: no key leaves it.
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
        let envelope = Envelope::decode(blob)?;
        Ok(ClaimedSender {
            account_id: AccountId::of(&envelope.sender_identity),
            device_id: envelope.sender_device,
        })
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
    /// verified `DeviceList`. It cannot start a session: a `PreKeySignalMessage`
    /// is refused here ([`pigeon_crypto::error::CryptoError::BindingRequired`])
    /// and goes through [`Inbox::begin_first_message`].
    ///
    /// The record is read from `store`, decrypted on, and written back with the
    /// advanced ratchet **before** the plaintext is returned, with the
    /// compare-and-swap of `Session::commit_record`: `store` holds the caller's
    /// open transaction, so the read and the write are one step. A message that
    /// does not open, or whose padding is wrong, leaves the stored record as it
    /// was.
    ///
    /// # Errors
    /// [`CoreError::SenderMismatch`] when the envelope names another account or
    /// device id than `sender`; [`CoreError::NoSession`] when `store` holds no
    /// record of `sender`, or one the import refuses (such a row counts as no
    /// record, ADR 0011 section 2.6, R2); [`CoreError::Crypto`] for a message
    /// that does not authenticate, a replay or a `PreKeySignalMessage`;
    /// [`CoreError::Padding`] for a plaintext that is not padded;
    /// [`CoreError::PayloadEnvelope`] and [`CoreError::WriteGrant`] for a
    /// payload that is not one canonical envelope or whose grant body is not
    /// exactly one record (the record is not advanced);
    /// [`CoreError::SessionRecord`] when the store fails or the record moved.
    pub fn open_established(
        &self,
        account: &Account,
        blob: &[u8],
        sender: &RemoteDevice,
        store: &mut dyn SessionRecordStore,
    ) -> Result<OpenOutcome, CoreError> {
        let envelope = Envelope::decode(blob)?;
        if AccountId::of(&envelope.sender_identity) != *sender.account_id()
            || envelope.sender_device != sender.device_id()
        {
            return Err(CoreError::SenderMismatch);
        }
        let record = store
            .read_record(&SessionRecordAddress::of(sender)?)
            .map_err(|_| SessionRecordError::StoreFailed)?
            .ok_or(CoreError::NoSession)?;
        let mut session = match Session::import_record(
            &account.identity()?,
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
        let payload = OpenedPayload::read(padding::unpad_ratchet(&padded)?)?;
        let provenance = session.provenance();
        session.commit_record(store)?;
        Ok(OpenOutcome::bound(payload, None, provenance))
    }

    /// Opens one mailbox blob: reads the envelope, decrypts with the session
    /// of its sender (starting one for a first message) and removes the
    /// padding that was applied to the plaintext.
    ///
    /// The held prekeys are borrowed for a first message and never moved: a
    /// garbled, replayed or forged first blob, or one with bad padding, costs
    /// the inbox nothing (card PS-163). A successful open leaves the spent
    /// one-time prekey in the set until the caller removes it; the outcome
    /// names it only when this open was a fresh accept (see [`OpenOutcome`]).
    ///
    /// # Errors
    /// A [`CoreError`] for malformed padding or envelope, a ciphertext that
    /// does not authenticate, or a replay (the session of its sender, or a
    /// one-time prekey no longer held, refuse it).
    pub fn open(&mut self, account: &Account, blob: &[u8]) -> Result<OpenOutcome, CoreError> {
        let envelope = Envelope::decode(blob)?;
        let sender = AccountId::of(&envelope.sender_identity);
        let key = (sender, envelope.sender_device);
        if let Some(session) = self.sessions.get_mut(&key) {
            let padded = session.decrypt(&envelope.ciphertext)?;
            return Ok(OpenOutcome::raw(remove_padding(&padded)?, None));
        }
        let mut session = Session::accept(
            &account.identity()?,
            &self.prekeys,
            &sender,
            envelope.sender_device,
            Arc::clone(&self.clock),
        )?;
        let padded = session.decrypt(&envelope.ciphertext)?;
        let plaintext = remove_padding(&padded)?;
        let spent_one_time_prekey = first_message_one_time_prekey_id(&envelope.ciphertext)?;
        self.sessions.insert(key, session);
        Ok(OpenOutcome::raw(plaintext, spent_one_time_prekey))
    }
}

/// The payload of a decrypted plain ratchet padded plaintext (padding version
/// 2, ADR 0011 section 2.6), in a wiped-on-drop buffer.
fn remove_padding(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    Ok(Zeroizing::new(padding::unpad_ratchet(padded)?.to_vec()))
}

#[cfg(test)]
mod tests;
