// SPDX-License-Identifier: AGPL-3.0-only
//! The receiving side: publish prekeys, then open the blobs that arrive in the
//! mailbox.
//!
//! One inbox serves one device. The first message from a sender completes the
//! key agreement with the private prekeys; those are single use, so a second
//! sender needs a fresh bundle (publishing many prekeys is a later card).

use std::{collections::HashMap, sync::Arc};

use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    prekeys::{PrivatePrekeys, PublicBundle, generate_prekeys_with_registration_id},
    session::Session,
};
use zeroize::Zeroizing;

use crate::{account::Account, envelope::Envelope, error::CoreError, padding};

/// Sessions with the senders that wrote to this device, plus the prekeys still
/// waiting for a first message.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct Inbox {
    prekeys: Option<PrivatePrekeys>,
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
            prekeys: Some(prekeys),
            sessions: HashMap::new(),
            clock,
        };
        Ok((inbox, bundle))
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
