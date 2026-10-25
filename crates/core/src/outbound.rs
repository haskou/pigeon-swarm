// SPDX-License-Identifier: AGPL-3.0-only
//! The sending side: start a session from a contact card, then turn plaintexts
//! into padded mailbox blobs.
//!
//! Two kinds of conversation, side by side until the removal slice of PS-438:
//!
//! - **Account-only** ([`OutboundConversation::start`]): envelope v1, no device
//!   key, no binding, no records. [`OutboundConversation::seal`].
//! - **Device-bound** ([`OutboundConversation::start_to_device`]): every message
//!   the session seals while it is still session-starting carries the CB1
//!   binding and the sender's signed records inside the padded plaintext
//!   ([`crate::frame`], ADR 0011 section 2.6). [`OutboundConversation::seal_from_device`]
//!   does it; the plain [`OutboundConversation::seal`] is refused by the session
//!   for such a state.

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    identity::IdentityPublicKey,
    identity_records::device_list::{RemoteDevice, VerifiedDeviceList},
    session::{Session, binding::BindingError},
};
use pigeon_proto::directory::OneTimePrekey;
use zeroize::Zeroizing;

use crate::{
    account::Account,
    contact::ContactCard,
    envelope::Envelope,
    error::CoreError,
    frame::{self, FrameError},
    padding,
};

/// What a sending device holds to start a session with its records: the key it
/// signs the binding with, its account's own held `DeviceList` (the key must be
/// the active holder of the device id in it, rule I2) and the exact signed
/// bytes of the account's `IdentityDoc` and `DeviceList` to attach.
///
/// The record bytes are the ones the profile published and kept; they are never
/// signed again at send time, because a second signature at one version is a
/// fork that every receiver reports (PS-478). No `Debug`, `Clone` or
/// `Serialize`: it borrows the device key.
pub struct SendingDevice<'a> {
    device_key: &'a DeviceAuthKey,
    own_devices: &'a VerifiedDeviceList,
    identity_doc: &'a [u8],
    device_list: &'a [u8],
}

impl<'a> SendingDevice<'a> {
    /// The sending device's key and records.
    ///
    /// # Errors
    /// [`FrameError::EmptyRecord`] or [`FrameError::RecordTooLarge`] for a
    /// record the receiver would refuse before it reads it.
    pub fn new(
        device_key: &'a DeviceAuthKey,
        own_devices: &'a VerifiedDeviceList,
        identity_doc: &'a [u8],
        device_list: &'a [u8],
    ) -> Result<Self, FrameError> {
        frame::check_record(identity_doc)?;
        frame::check_record(device_list)?;
        Ok(Self {
            device_key,
            own_devices,
            identity_doc,
            device_list,
        })
    }
}

/// Whether the conversation names the remote device by key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Account and device id only: envelope v1, nothing to bind.
    AccountOnly,
    /// Started from a verified `RemoteDevice` and bundle (decision S2).
    DeviceBound,
}

/// A session with one remote device, ready to seal messages for its mailbox.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct OutboundConversation {
    session: Session,
    sender_identity: IdentityPublicKey,
    sender_device: DeviceId,
    mode: Mode,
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
            mode: Mode::AccountOnly,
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
    /// The first message goes out with [`OutboundConversation::seal_from_device`].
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
            mode: Mode::DeviceBound,
        })
    }

    /// Pads `plaintext` to its padded size, encrypts it and wraps the
    /// ciphertext in an envelope: the stored blob.
    ///
    /// The padding is inside the encryption, so the node sees a blob whose
    /// length depends only on the padded size and on whether this message
    /// starts the session (spec section 4.8).
    ///
    /// A device-bound conversation that is still session-starting does not seal
    /// here: the session refuses it ([`pigeon_crypto::error::CryptoError::BindingRequired`]),
    /// because such a message must carry the binding. Use
    /// [`OutboundConversation::seal_from_device`].
    ///
    /// # Errors
    /// [`CoreError::Padding`] past `MAX_PAYLOAD_BYTES`; [`CoreError::Crypto`]
    /// if the session fails or refuses.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let padded = Zeroizing::new(padding::pad(plaintext)?);
        let ciphertext = self.session.encrypt(&padded)?;
        Ok(self.envelope(ciphertext).encode())
    }

    /// Seals `plaintext` on a device-bound conversation.
    ///
    /// While the session is still session-starting (until a reply is
    /// decrypted), every message carries a frame inside its padded plaintext:
    /// the CB1 binding for the current session state, the sender's
    /// `IdentityDoc` and `DeviceList`, then `plaintext` (ADR 0011 section 2.6).
    /// The binding is signed again for each message, and the frame goes in the
    /// smallest padding bucket that holds it, never below 16 KiB. Once the
    /// state has decrypted a reply the message is a plain padded ratchet
    /// message, as [`OutboundConversation::seal`] makes.
    ///
    /// # Errors
    /// [`CoreError::NotDeviceBound`] on an account-only conversation;
    /// [`CoreError::Binding`] when no binding can be made (the start is stale,
    /// this device is not active in its own list, the sealed message names
    /// another base key); [`CoreError::Frame`] and [`CoreError::Padding`] when
    /// the frame does not fit the largest bucket (nothing is sent);
    /// [`CoreError::Crypto`] if the session fails.
    pub fn seal_from_device(
        &mut self,
        plaintext: &[u8],
        sender: &SendingDevice<'_>,
    ) -> Result<Vec<u8>, CoreError> {
        if self.mode != Mode::DeviceBound {
            return Err(CoreError::NotDeviceBound);
        }
        let pending = match self
            .session
            .session_binding(sender.device_key, sender.own_devices)
        {
            Ok(pending) => pending,
            Err(BindingError::NotSessionStarting) => return self.seal(plaintext),
            Err(refused) => return Err(refused.into()),
        };
        let frame = frame::encode(
            pending.binding(),
            sender.identity_doc,
            sender.device_list,
            plaintext,
        )?;
        let padded = Zeroizing::new(padding::pad_session_start(&frame)?);
        let ciphertext = pending.seal(&padded)?;
        Ok(self.envelope(ciphertext).encode())
    }

    /// The envelope that names this device as the sender.
    fn envelope(&self, ciphertext: Vec<u8>) -> Envelope {
        Envelope {
            sender_identity: self.sender_identity,
            sender_device: self.sender_device,
            ciphertext,
        }
    }
}
