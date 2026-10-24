// SPDX-License-Identifier: AGPL-3.0-only
//! The sending side: start a session from a contact card, then turn plaintexts
//! into padded mailbox blobs.

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock, device::DeviceId, device_bundle::VerifiedDeviceBundle,
    identity::IdentityPublicKey, identity_records::device_list::RemoteDevice, session::Session,
};
use pigeon_proto::directory::OneTimePrekey;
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

    /// Starts a session with the device `remote` names, bound to that device's
    /// key (decision S2, ADR 0011 section 2.6, ADR 0014 section 2.6).
    ///
    /// `remote` comes from the verified `DeviceList` of the recipient and
    /// `bundle` from `VerifiedDeviceBundle::verify` for that same device, so
    /// the keys that sign the prekeys are proven to belong to its current
    /// holder. `one_time_prekey` is the one the node handed out, or `None`
    /// when its pool was empty. If the device id is later reused by another
    /// key, this conversation is never found for the new device.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] when `bundle` was verified for another device
    /// than `remote`, the one-time prekey is not a canonical key, or the key
    /// derivation fails.
    pub fn start_to_device(
        account: &Account,
        remote: &RemoteDevice,
        bundle: &VerifiedDeviceBundle,
        one_time_prekey: Option<&OneTimePrekey>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let identity = account.identity()?;
        let session = Session::initiate_to_device_with_registration_id(
            &identity,
            account.device_id(),
            account.registration_id(),
            remote,
            bundle,
            one_time_prekey,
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
