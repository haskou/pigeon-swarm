// SPDX-License-Identifier: AGPL-3.0-only
//! The sending side: start a session from a contact card, then turn plaintexts
//! into padded mailbox blobs.

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock, device::DeviceId, identity::IdentityPublicKey, session::Session,
};
use zeroize::Zeroizing;

use crate::{
    account::Account, contact::ContactCard, envelope::Envelope, error::CoreError, padding,
};

/// A session with one remote device, ready to seal messages for its mailbox.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct OutboundConversation {
    session: Session,
    sender_identity: IdentityPublicKey,
    sender_device: DeviceId,
}

impl OutboundConversation {
    /// Starts a session with the device on `card`.
    ///
    /// The account to talk to is the one the card names; the session refuses a
    /// bundle whose identity key does not hash to it.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] when the bundle is invalid or the key derivation fails.
    pub fn start(
        account: &Account,
        card: &ContactCard,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let identity = account.identity()?;
        let session = Session::initiate_with_registration_id(
            &identity,
            account.device_id(),
            account.registration_id(),
            &card.account_id(),
            card.bundle(),
            clock,
        )?;
        Ok(Self {
            session,
            sender_identity: identity.public_key()?,
            sender_device: account.device_id(),
        })
    }

    /// Pads `plaintext` to its padded size, encrypts it and wraps the
    /// ciphertext in an envelope: the stored blob.
    ///
    /// The padding is inside the encryption, so the node sees a blob whose
    /// length depends only on the padded size and on whether this message
    /// starts the session (spec section 4.8).
    ///
    /// # Errors
    /// [`CoreError::Padding`] past `MAX_PAYLOAD_BYTES`; [`CoreError::Crypto`]
    /// if the session fails.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let padded = Zeroizing::new(padding::pad(plaintext)?);
        let ciphertext = self.session.encrypt(&padded)?;
        let envelope = Envelope {
            sender_identity: self.sender_identity,
            sender_device: self.sender_device,
            ciphertext,
        };
        Ok(envelope.encode())
    }
}
