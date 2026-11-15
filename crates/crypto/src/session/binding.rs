// SPDX-License-Identifier: AGPL-3.0-only
//! The CB1 session binding (ADR 0011 section 2.6, card PS-481): a signature by
//! the initiating device's authentication key over the 190 bytes that name the
//! session state it started, so the responder can reply on that very state.
//!
//! Two sides, both here:
//!
//! - **Initiator** (rules I1 to I4): [`Session::session_binding`] is step one
//!   and [`PendingBinding::seal`] step two. The pending value holds the session
//!   mutably between the two, so the record cannot change in between, and the
//!   seal checks that the sealed message names the signed base key before the
//!   stored record moves.
//! - **Responder** (rules V1 to V5): `UnboundFirstMessage::bind` in
//!   `first_message` calls the crate-private `verify_for_responder`.
//!
//! The statement is `pigeon_proto::session_binding::session_binding_signed_bytes`,
//! rebuilt from authenticated values by the verifier and never parsed. The
//! signature is `XEdDSA` through [`DeviceAuthKey::sign`] and
//! [`DeviceAuthPublicKey::verify`]; nothing new is signed, derived or drawn
//! (ADR 0013 does not change). The signature is a transferable proof that the
//! initiator's device started a session with the responder's device
//! ("Deniability of contact" in the ADR): it is never logged, stored or
//! forwarded, which is why it has its own type.

use std::fmt;

use libsignal_protocol::{
    CiphertextMessage, InMemSessionStore, SessionRecord, SessionStore, SessionUsabilityRequirements,
};
use pigeon_proto::session_binding::{
    BASE_KEY_BYTES, SESSION_BINDING_SIGNED_BYTES, SessionBindingFields,
    session_binding_signed_bytes,
};
use thiserror::Error;
use zeroize::Zeroizing;

use super::{MAX_PLAINTEXT_BYTES, Session};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN};
use crate::error::{CryptoError, internal, map_protocol_error};
use crate::framing;
use crate::identity_records::device_list::{RemoteDevice, VerifiedDeviceList};
use crate::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use crate::keys::{CurvePublicKey, message as key_message, signature_scalar_is_canonical};
use crate::random::AbortingRng;
use crate::ready::run_ready;

/// Why a session binding was not made or was refused (ADR 0011 section 2.6,
/// "Failure modes"). Carries no key, signature or plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BindingError {
    /// The binding is refused: not 64 bytes, a scalar `s >= L` (V1), a base key
    /// that is not canonical (V2), or a signature that does not verify under the
    /// claimed device's key (V4).
    #[error("the session binding is not valid")]
    Invalid,
    /// The device given to `bind` is not the account and device id that the
    /// first message claimed, or the message's identity key is not that
    /// account's (V3, step 5 of decrypt-then-bind).
    #[error("the device is not the one the first message claimed")]
    DeviceMismatch,
    /// The session's current state was not started here, or its first message
    /// was already answered: there is nothing to bind (I1).
    #[error("the session has no session-starting state to bind")]
    NotSessionStarting,
    /// The session-starting state is older than libsignal's limit for an
    /// unanswered start: nothing is signed, and the send starts a new session
    /// from a fresh bundle (I2, I4, R4).
    #[error("the session start is stale")]
    StaleStart,
    /// This device is not the active holder of its id in the account's own
    /// device list, so it sends nothing (I2).
    #[error("this device is not active in the account's device list")]
    OwnDeviceNotActive,
    /// The sealed message does not name the base key that was signed. Nothing
    /// is sent and the stored session is unchanged (I3).
    #[error("the sealed message does not carry the signed base key")]
    BaseKeyMismatch,
    /// A failure of the session itself (size, libsignal, the random source).
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The 64-byte `XEdDSA` signature of a session binding (ADR 0011 section 2.6,
/// S3), as it travels in the first-message frame.
///
/// A type of its own because [`DeviceAuthSignature`] derives `Debug` and prints
/// its 64 bytes: a `{:?}` of a frame or error struct would put a transferable
/// proof of contact in a log (PS-490 finding F8). `Debug` here prints no bytes;
/// there is no `Serialize` and no `Display`. Not secret, but never stored or
/// forwarded once checked.
#[derive(Clone)]
pub struct SessionBinding([u8; SIGNATURE_LEN]);

impl SessionBinding {
    /// Reads the 64-byte field of a frame.
    ///
    /// # Errors
    ///
    /// [`BindingError::Invalid`] unless `bytes` is exactly 64 bytes (V1).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BindingError> {
        <[u8; SIGNATURE_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| BindingError::Invalid)
    }

    /// The 64 bytes, for the frame that core builds.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionBinding(<redacted>)")
    }
}

/// What a session started here remembers for step one of the binding: whom it
/// was started with and who this device is (ADR 0011 section 2.6, I2).
#[derive(Clone)]
pub(super) struct Initiation {
    pub(super) responder: Responder,
    pub(super) own_account: AccountId,
    pub(super) own_device: DeviceId,
}

/// The id a binding statement names for one party: an account, or the
/// linking temporary identity of a device being provisioned (ADR 0025
/// §2.8.1). Both fill the same 32-byte field. Crate-private and with no
/// conversion either way, so a temporary id never passes for an `AccountId`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PartyId {
    /// An account, from verified state.
    Account(AccountId),
    /// A linking temporary identity, from a verified linking bundle or the
    /// temporary identity itself.
    LinkingTemporary(LinkingTemporaryId),
}

impl PartyId {
    /// The 32 bytes of the statement field.
    fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::Account(account) => account.as_bytes(),
            Self::LinkingTemporary(temporary) => temporary.as_bytes(),
        }
    }
}

/// The responder fields of a binding statement: the device a session was
/// started with. Made only from a [`RemoteDevice`] (a verified `DeviceList`)
/// or from a `VerifiedLinkingTarget` (a verified linking bundle, ADR 0025
/// §2.8.1 amending ADR 0011 §2.6), the two verified sources rule I1 accepts.
#[derive(Clone, Copy)]
pub(super) struct Responder {
    pub(super) party: PartyId,
    pub(super) device_id: DeviceId,
    pub(super) key: DeviceAuthPublicKey,
}

impl From<&RemoteDevice> for Responder {
    fn from(device: &RemoteDevice) -> Self {
        Self {
            party: PartyId::Account(*device.account_id()),
            device_id: device.device_id(),
            key: *device.key(),
        }
    }
}

/// The two devices and the base key that a statement names. The initiator is
/// always an account's device (it holds a `DeviceList`); the responder may be
/// a temporary device.
struct Parties<'a> {
    initiator_account: &'a AccountId,
    initiator_device: DeviceId,
    initiator_key: &'a DeviceAuthPublicKey,
    responder: &'a PartyId,
    responder_device: DeviceId,
    responder_key: &'a DeviceAuthPublicKey,
    base_key: &'a [u8; BASE_KEY_BYTES],
}

/// The 190 bytes for `parties` (S2).
fn statement(parties: &Parties<'_>) -> Result<[u8; SESSION_BINDING_SIGNED_BYTES], CryptoError> {
    session_binding_signed_bytes(&SessionBindingFields {
        initiator_account_id: parties.initiator_account.as_bytes(),
        initiator_device_id: parties.initiator_device.get(),
        initiator_device_key: &parties.initiator_key.serialize(),
        responder_account_id: parties.responder.as_bytes(),
        responder_device_id: parties.responder_device.get(),
        responder_device_key: &parties.responder_key.serialize(),
        base_key: parties.base_key,
    })
    .map_err(|_| CryptoError::InvalidDeviceId)
}

/// V1 to V4 for the responder: `s < L` first, then the base key's canonical
/// form, then the rebuilt statement against the signature under `initiator`.
///
/// `base_key` is the base key of the `PreKeySignalMessage` that libsignal
/// decrypted, never a value from the frame. The responder fields are this
/// device's own.
pub(super) fn verify_for_responder(
    binding: &SessionBinding,
    initiator: &RemoteDevice,
    responder: (&PartyId, DeviceId, &DeviceAuthPublicKey),
    base_key: &CurvePublicKey,
) -> Result<(), BindingError> {
    if !signature_scalar_is_canonical(&binding.0) {
        return Err(BindingError::Invalid);
    }
    let base_key = base_key.serialize();
    let bytes = statement(&Parties {
        initiator_account: initiator.account_id(),
        initiator_device: initiator.device_id(),
        initiator_key: initiator.key(),
        responder: responder.0,
        responder_device: responder.1,
        responder_key: responder.2,
        base_key: &base_key,
    })?;
    verify_statement(initiator.key(), &bytes, binding)
}

/// V4: the signature over `bytes` under the initiator's device key.
fn verify_statement(
    initiator_key: &DeviceAuthPublicKey,
    bytes: &[u8; SESSION_BINDING_SIGNED_BYTES],
    binding: &SessionBinding,
) -> Result<(), BindingError> {
    let signature = DeviceAuthSignature::from_bytes(&binding.0)?;
    initiator_key
        .verify(bytes, &signature)
        .map_err(|_| BindingError::Invalid)
}

/// Step one of the initiator (I4) done: the binding for the session's current
/// state, and the exclusive hold on the session until [`PendingBinding::seal`]
/// (or a drop, which changes nothing).
pub struct PendingBinding<'a> {
    session: &'a mut Session,
    binding: SessionBinding,
    base_key: [u8; BASE_KEY_BYTES],
}

impl Session {
    /// Step one of the initiator (ADR 0011 section 2.6, I1, I2, I4): signs the
    /// binding for the current session-starting state of this session, which
    /// must have been started here from a verified bundle
    /// ([`Session::initiate_to_device_with_registration_id`]).
    ///
    /// `device_key` is this device's authentication key and `own_devices` the
    /// account's own held device list: the key must be the active holder of this
    /// device's id in it. The age check uses the session's injected clock and
    /// libsignal's public
    /// `has_usable_sender_chain(now, NotStale)`, so a stale start is refused
    /// before anything is signed (PS-490 F7); no copy of libsignal's 30 days
    /// lives here. Core puts [`PendingBinding::binding`] into the first-message
    /// frame and passes the padded plaintext to [`PendingBinding::seal`].
    ///
    /// # Errors
    ///
    /// [`BindingError::NotSessionStarting`] if the session was not started
    /// here or its current state decrypted a reply already;
    /// [`BindingError::StaleStart`]; [`BindingError::OwnDeviceNotActive`];
    /// [`BindingError::Crypto`] if libsignal or the signer fails.
    pub fn session_binding(
        &mut self,
        device_key: &DeviceAuthKey,
        own_devices: &VerifiedDeviceList,
    ) -> Result<PendingBinding<'_>, BindingError> {
        let initiation = self
            .initiation
            .clone()
            .ok_or(BindingError::NotSessionStarting)?;
        let record = self.current_record()?;
        // I1: libsignal sets the pending Kyber ciphertext when it starts the
        // state and clears it when the state decrypts a reply.
        if record.get_kyber_ciphertext().map_err(internal)?.is_none() {
            return Err(BindingError::NotSessionStarting);
        }
        let usable = record
            .has_usable_sender_chain(self.clock.now(), SessionUsabilityRequirements::NotStale)
            .map_err(internal)?;
        if !usable {
            return Err(BindingError::StaleStart);
        }
        let own_key = device_key.public_key()?;
        let listed = own_devices.active_device(initiation.own_device);
        if !listed.is_some_and(|device| {
            device.account_id() == &initiation.own_account && device.key() == &own_key
        }) {
            return Err(BindingError::OwnDeviceNotActive);
        }
        // The record's own base key is canonical when libsignal generated it;
        // the same check as V2 (ADR 0001 section 2.9) guards the signed value.
        let base_key = CurvePublicKey::from_serialized(record.alice_base_key().map_err(internal)?)
            .map_err(internal)?
            .serialize();
        let bytes = statement(&Parties {
            initiator_account: &initiation.own_account,
            initiator_device: initiation.own_device,
            initiator_key: &own_key,
            responder: &initiation.responder.party,
            responder_device: initiation.responder.device_id,
            responder_key: &initiation.responder.key,
            base_key: &base_key,
        })?;
        let signature = device_key.sign(&bytes)?;
        Ok(PendingBinding {
            session: self,
            binding: SessionBinding(*signature.as_bytes()),
            base_key,
        })
    }

    /// The stored record for the remote device, if any.
    fn current_record(&self) -> Result<SessionRecord, BindingError> {
        run_ready(self.sessions.load_session(&self.remote))?
            .map_err(internal)?
            .ok_or(BindingError::NotSessionStarting)
    }
}

impl PendingBinding<'_> {
    /// The binding to put in the frame (ADR 0011 section 2.6, S3).
    #[must_use]
    pub const fn binding(&self) -> &SessionBinding {
        &self.binding
    }

    /// The gate of [`crate::secret_payload::SecretPayload`] for this session.
    pub(crate) const fn refuse_unless_send_ready(&self) -> Result<(), CryptoError> {
        self.session.refuse_unless_send_ready()
    }

    /// Step two (I3, I4): seals `plaintext` (the padded frame that carries
    /// [`PendingBinding::binding`]) on a copy of the stored record, and moves the
    /// copy into the session only if the sealed message is a
    /// `PreKeySignalMessage` that names the signed base key. Returns the framed
    /// ciphertext, as [`Session::encrypt`] does.
    ///
    /// # Errors
    ///
    /// [`BindingError::Crypto`] with [`CryptoError::MessageTooLarge`] past
    /// [`MAX_PLAINTEXT_BYTES`]; [`BindingError::BaseKeyMismatch`] when the
    /// sealed message names another base key or is not session-starting (the
    /// session is unchanged and nothing may be sent).
    pub fn seal(self, plaintext: &[u8]) -> Result<Vec<u8>, BindingError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge.into());
        }
        let session = self.session;
        let mut copy = InMemSessionStore::new();
        let stored = session.current_record()?;
        let serialized = Zeroizing::new(stored.serialize().map_err(internal)?);
        let duplicate = SessionRecord::deserialize(&serialized).map_err(internal)?;
        run_ready(copy.store_session(&session.remote, &duplicate))?.map_err(internal)?;
        let now = session.clock.now();
        let mut rng = AbortingRng;
        // The record is a copy, the identity store is the session's own:
        // `message_encrypt` calls `save_identity` on it with the key already
        // pinned for this remote, which changes nothing, also when the base-key
        // check below refuses the message.
        let message = run_ready(libsignal_protocol::message_encrypt(
            plaintext,
            &session.remote,
            &session.local,
            &mut copy,
            &mut session.identity,
            now,
            &mut rng,
        ))?
        .map_err(|error| map_protocol_error(&error))?;
        let names_signed_base_key = matches!(
            &message,
            CiphertextMessage::PreKeySignalMessage(prekey)
                if key_message::base_key(prekey).is_ok_and(|key| key.serialize() == self.base_key)
        );
        if !names_signed_base_key {
            return Err(BindingError::BaseKeyMismatch);
        }
        let sealed = run_ready(copy.load_session(&session.remote))?
            .map_err(internal)?
            .ok_or(CryptoError::Internal)?;
        run_ready(session.sessions.store_session(&session.remote, &sealed))?.map_err(internal)?;
        Ok(framing::frame(&message)?)
    }
}

#[cfg(test)]
mod tests;
