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
//! Two ways to open, side by side until the callers move (PS-438): [`Inbox::open`]
//! names the sender by account and device id only; [`Inbox::peek_sender`] plus
//! [`Inbox::open_from_device`] bind the session to the device key of a
//! verified `DeviceList` (decision S2).

use std::{collections::HashMap, fmt, sync::Arc};

use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::RemoteDevice,
    prekeys::{PrivatePrekeys, PublicBundle, generate_prekeys_with_registration_id},
    session::{Session, first_message_one_time_prekey_id},
};
use zeroize::Zeroizing;

use crate::{account::Account, envelope::Envelope, error::CoreError, padding};

/// What a mailbox blob claims about its sender, before anything is decrypted.
///
/// Both fields are claims: the caller looks the account up (the sender's
/// verified `DeviceList`, `active_device`) and hands the resulting
/// [`RemoteDevice`] to [`Inbox::open_from_device`], which refuses a blob that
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
/// No `Clone` or `Serialize`; `Debug` is written by hand and leaves the
/// plaintext out, because it is message content.
pub struct OpenOutcome {
    /// The decrypted payload with its padding removed, wiped on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The id of the one-time prekey a fresh accept spent, if any.
    pub spent_one_time_prekey: Option<u32>,
}

impl fmt::Debug for OpenOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenOutcome")
            .field("spent_one_time_prekey", &self.spent_one_time_prekey)
            .finish_non_exhaustive()
    }
}

/// Key of a device-bound session: the id and the key of the device, so a new
/// holder of a reused device id never finds the session of the old one.
type DeviceSessionKey = (AccountId, DeviceId, DeviceAuthPublicKey);

/// Sessions with the senders that wrote to this device, plus the prekeys still
/// waiting for a first message.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct Inbox {
    /// The held set. Never moved out by an open: see the module documentation.
    prekeys: PrivatePrekeys,
    sessions: HashMap<(AccountId, DeviceId), Session>,
    device_sessions: HashMap<DeviceSessionKey, Session>,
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
            device_sessions: HashMap::new(),
            clock,
        };
        Ok((inbox, bundle))
    }

    /// An inbox that accepts first messages with `prekeys`, the private halves
    /// of the bundle the device published in the directory (the profile keeps
    /// them sealed). It is meant for [`Inbox::open_from_device`].
    #[must_use]
    pub fn with_prekeys(prekeys: PrivatePrekeys, clock: Arc<dyn Clock>) -> Self {
        Self {
            prekeys,
            sessions: HashMap::new(),
            device_sessions: HashMap::new(),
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
    /// The caller verifies the account's `DeviceList` and passes the active
    /// device to [`Inbox::open_from_device`].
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

    /// Reads the one-time prekey id a first message names, without decrypting
    /// it. `Some(id)` when the sender spent a one-time prekey, `None` when the
    /// first message was sent without one.
    ///
    /// To learn which prekey an open really spent, use
    /// [`OpenOutcome::spent_one_time_prekey`] instead.
    ///
    /// The envelope is decoded as in [`Inbox::peek_sender`].
    ///
    /// The id is an unauthenticated claim until the open succeeds: anyone who
    /// can write to the mailbox can put any id in a blob. A caller must remove
    /// the prekey with that id only when [`Inbox::open_from_device`] reports it
    /// in [`OpenOutcome::spent_one_time_prekey`] (a fresh accept that
    /// succeeded), never on the claim alone, or a forged blob would burn a
    /// prekey that a real sender still needs (PS-433 R1).
    ///
    /// # Errors
    /// [`CoreError::Envelope`] when the blob is not a valid envelope;
    /// [`CoreError::Crypto`] (`MalformedMessage`) when the ciphertext does not
    /// parse or is not a first message, and `MessageTooLarge` past the
    /// ciphertext limit.
    pub fn first_message_prekey_id(blob: &[u8]) -> Result<Option<u32>, CoreError> {
        let envelope = Envelope::decode(blob)?;
        Ok(first_message_one_time_prekey_id(&envelope.ciphertext)?)
    }

    /// Opens one mailbox blob from `sender`, a device taken from the sender's
    /// verified `DeviceList` (decision S2). The session is bound to that
    /// device's key; the first message completes the key agreement with the
    /// private prekeys given to [`Inbox::with_prekeys`].
    ///
    /// A first message that does not open leaves the held prekeys as they
    /// were, whatever the cause (see [`Inbox::open`]). The outcome says which
    /// one-time prekey a fresh accept spent (see [`OpenOutcome`]).
    ///
    /// # Errors
    /// [`CoreError::SenderMismatch`] when the envelope names another account or
    /// device id than `sender`; otherwise as [`Inbox::open`].
    pub fn open_from_device(
        &mut self,
        account: &Account,
        blob: &[u8],
        sender: &RemoteDevice,
    ) -> Result<OpenOutcome, CoreError> {
        let envelope = Envelope::decode(blob)?;
        if AccountId::of(&envelope.sender_identity) != *sender.account_id()
            || envelope.sender_device != sender.device_id()
        {
            return Err(CoreError::SenderMismatch);
        }
        let key = (*sender.account_id(), sender.device_id(), *sender.key());
        if let Some(session) = self.device_sessions.get_mut(&key) {
            let padded = session.decrypt(&envelope.ciphertext)?;
            return Ok(OpenOutcome {
                plaintext: remove_padding(&padded)?,
                spent_one_time_prekey: None,
            });
        }
        let mut session = Session::accept_from_device(
            &account.identity()?,
            &self.prekeys,
            sender,
            Arc::clone(&self.clock),
        )?;
        let padded = session.decrypt(&envelope.ciphertext)?;
        let plaintext = remove_padding(&padded)?;
        let spent_one_time_prekey = first_message_one_time_prekey_id(&envelope.ciphertext)?;
        self.device_sessions.insert(key, session);
        Ok(OpenOutcome {
            plaintext,
            spent_one_time_prekey,
        })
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
            return Ok(OpenOutcome {
                plaintext: remove_padding(&padded)?,
                spent_one_time_prekey: None,
            });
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
        Ok(OpenOutcome {
            plaintext,
            spent_one_time_prekey,
        })
    }
}

/// The payload of a decrypted, padded plaintext, in a wiped-on-drop buffer.
fn remove_padding(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    Ok(Zeroizing::new(padding::unpad(padded)?.to_vec()))
}
