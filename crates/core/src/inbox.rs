// SPDX-License-Identifier: AGPL-3.0-only
//! The receiving side: publish prekeys, then open the blobs that arrive in the
//! mailbox.
//!
//! One inbox serves one device. The first message from a sender completes the
//! key agreement with the private prekeys; those are single use, so a second
//! sender needs a fresh bundle (publishing many prekeys is a later card).
//!
//! Two ways to open, side by side until the callers move (PS-438): [`Inbox::open`]
//! names the sender by account and device id only; [`Inbox::peek_sender`] plus
//! [`Inbox::open_from_device`] bind the session to the device key of a
//! verified `DeviceList` (decision S2).

use std::{collections::HashMap, sync::Arc};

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

/// Key of a device-bound session: the id and the key of the device, so a new
/// holder of a reused device id never finds the session of the old one.
type DeviceSessionKey = (AccountId, DeviceId, DeviceAuthPublicKey);

/// Sessions with the senders that wrote to this device, plus the prekeys still
/// waiting for a first message.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct Inbox {
    prekeys: Option<PrivatePrekeys>,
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
            prekeys: Some(prekeys),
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
            prekeys: Some(prekeys),
            sessions: HashMap::new(),
            device_sessions: HashMap::new(),
            clock,
        }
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
    /// The envelope is decoded as in [`Inbox::peek_sender`].
    ///
    /// The id is an unauthenticated claim until the open succeeds: anyone who
    /// can write to the mailbox can put any id in a blob. A caller must remove
    /// the prekey with that id only after [`Inbox::open_from_device`] succeeded
    /// on a fresh accept (a first message that started a session), never on
    /// the claim alone, or a forged blob would burn a prekey that a real
    /// sender still needs (PS-433 R1).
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
    /// A first message that does not decrypt still uses up the prekeys, as
    /// with [`Inbox::open`] (card PS-163).
    ///
    /// # Errors
    /// [`CoreError::SenderMismatch`] when the envelope names another account or
    /// device id than `sender`; otherwise as [`Inbox::open`].
    pub fn open_from_device(
        &mut self,
        account: &Account,
        blob: &[u8],
        sender: &RemoteDevice,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let envelope = Envelope::decode(blob)?;
        if AccountId::of(&envelope.sender_identity) != *sender.account_id()
            || envelope.sender_device != sender.device_id()
        {
            return Err(CoreError::SenderMismatch);
        }
        let key = (*sender.account_id(), sender.device_id(), *sender.key());
        if let Some(session) = self.device_sessions.get_mut(&key) {
            let padded = session.decrypt(&envelope.ciphertext)?;
            return remove_padding(&padded);
        }
        let prekeys = self.prekeys.take().ok_or(CoreError::NoPrekeysLeft)?;
        let mut session = Session::accept_from_device(
            &account.identity()?,
            prekeys,
            sender,
            Arc::clone(&self.clock),
        )?;
        let padded = session.decrypt(&envelope.ciphertext)?;
        let plaintext = remove_padding(&padded)?;
        self.device_sessions.insert(key, session);
        Ok(plaintext)
    }

    /// Opens one mailbox blob: reads the envelope, decrypts with the session
    /// of its sender (starting one for a first message) and removes the
    /// padding that was applied to the plaintext.
    ///
    /// A first message that does not decrypt still uses up the one-time
    /// prekeys: they are moved into the new session, and this function drops
    /// that session when the decryption fails. Until that changes (card
    /// PS-163), a garbled first blob costs the inbox its ability to accept
    /// new senders.
    ///
    /// # Errors
    /// A [`CoreError`] for malformed padding or envelope, a ciphertext that
    /// does not authenticate, a replay, or [`CoreError::NoPrekeysLeft`].
    pub fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let envelope = Envelope::decode(blob)?;
        let sender = AccountId::of(&envelope.sender_identity);
        let key = (sender, envelope.sender_device);
        if let Some(session) = self.sessions.get_mut(&key) {
            let padded = session.decrypt(&envelope.ciphertext)?;
            return remove_padding(&padded);
        }
        let prekeys = self.prekeys.take().ok_or(CoreError::NoPrekeysLeft)?;
        let mut session = Session::accept(
            &account.identity()?,
            prekeys,
            &sender,
            envelope.sender_device,
            Arc::clone(&self.clock),
        )?;
        let padded = session.decrypt(&envelope.ciphertext)?;
        let plaintext = remove_padding(&padded)?;
        self.sessions.insert(key, session);
        Ok(plaintext)
    }
}

/// The payload of a decrypted, padded plaintext, in a wiped-on-drop buffer.
fn remove_padding(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    Ok(Zeroizing::new(padding::unpad(padded)?.to_vec()))
}
