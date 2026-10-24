// SPDX-License-Identifier: AGPL-3.0-only
//! A one-to-one libsignal session: PQXDH key agreement and the Double Ratchet
//! (spec §3.2, spike S1).
//!
//! The initiator builds a session from the peer's [`PublicBundle`]
//! ([`Session::initiate`]); the responder builds one from the private halves of
//! the bundle it published ([`Session::accept`]) and the first message it
//! receives completes the handshake. Messages are framed with a one-byte type
//! tag (see `framing`) and travel as opaque bytes.
//!
//! All state is in memory, in stores implemented privately over libsignal's
//! store traits; persisting a session is the store card. No libsignal type
//! appears in this module's public signatures.

use std::sync::Arc;

use libsignal_protocol::{
    CiphertextMessage, InMemKyberPreKeyStore, InMemPreKeyStore, InMemSessionStore,
    InMemSignedPreKeyStore, KyberPreKeyStore, PreKeyStore, ProtocolAddress, SignalProtocolError,
    SignedPreKeyStore, message_decrypt, message_encrypt, process_prekey_bundle,
};
use pigeon_proto::directory::OneTimePrekey;
use rand09::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::account::AccountId;
use crate::address::{device_address, protocol_address};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_bundle::VerifiedDeviceBundle;
use crate::error::{CryptoError, DirectoryError, internal, map_protocol_error};
use crate::framing;
use crate::identity::IdentityPrivateKey;
use crate::identity_records::device_list::RemoteDevice;
use crate::identity_store::LocalIdentityStore;
use crate::prekeys::{MAX_REGISTRATION_ID, PrivatePrekeys, PublicBundle};
use crate::random::AbortingRng;
use crate::ready::run_ready;

/// The largest stored mailbox blob of `docs/architecture/v1-design.md` §4.5
/// ("Everything is padded to fixed sizes: 4, 16, 64 or 256 KiB"). The buckets
/// are sizes of the blob the node stores, so a whole session ciphertext, with
/// its padding header, must fit inside it.
const LARGEST_MAILBOX_BLOB_BYTES: usize = 256 * 1024;

/// Room reserved inside the largest mailbox blob for everything that is not
/// plaintext: the one-byte type tag of `framing`, libsignal's message framing
/// and, in a session-starting message, the PQXDH material (the Kyber1024
/// ciphertext is 1568 bytes), plus the header of the padding scheme that fills
/// the blob up to its bucket.
///
/// `tests/session.rs` measures a real session-starting message and a real
/// ratchet message against this reserve and checks that a part of it stays
/// free for the padding header.
pub const CIPHERTEXT_OVERHEAD_BYTES: usize = 4 * 1024;

/// Largest plaintext one message may carry: the largest mailbox blob of spec
/// §4.5 minus [`CIPHERTEXT_OVERHEAD_BYTES`] (256 KiB - 4 KiB = 258048 bytes),
/// so that the largest plaintext still fits one 256 KiB blob after framing,
/// libsignal overhead and the padding header (producer decision, PS-014
/// rework). Padding itself is the caller's job.
pub const MAX_PLAINTEXT_BYTES: usize = LARGEST_MAILBOX_BLOB_BYTES - CIPHERTEXT_OVERHEAD_BYTES;

/// Largest ciphertext [`Session::decrypt`] looks at, the largest mailbox blob
/// (`MAX_PLAINTEXT_BYTES + CIPHERTEXT_OVERHEAD_BYTES`); larger input is refused
/// before it is parsed (handbook: network input is size-limited first).
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_PLAINTEXT_BYTES + CIPHERTEXT_OVERHEAD_BYTES;

/// An established or pending one-to-one session with one remote device.
///
/// Holds libsignal session state, which libsignal does not wipe on drop (ADR
/// 0001 section 3, residual risk). No `Debug`, `Clone` or `Serialize`.
///
/// # Named exception to "re-derive, do not store"
///
/// ADR 0001 section 2.7 rule 3 says the identity private key is derived inside
/// one function scope. A session lives across many calls and libsignal asks the
/// identity store for the key pair on every one, so the session keeps a heap
/// copy of the 32-byte [`IdentityPrivateKey`] (`Zeroizing`, wiped when the
/// session is dropped). That is the cache form rule 3 allows ("cache the
/// 32-byte `IdentityPrivateKey`, never libsignal types"); the libsignal pair is
/// still rebuilt per call and never stored (see `identity_store`). The copy
/// lives exactly as long as the `Session`.
pub struct Session {
    local: ProtocolAddress,
    remote: ProtocolAddress,
    clock: Arc<dyn Clock>,
    identity: LocalIdentityStore,
    sessions: InMemSessionStore,
    pre_keys: InMemPreKeyStore,
    signed_pre_keys: InMemSignedPreKeyStore,
    kyber_pre_keys: InMemKyberPreKeyStore,
}

impl Session {
    /// Starts a session with the device in `remote` (PQXDH, initiator side).
    ///
    /// `own` is this account's identity key and `own_device_id` this device.
    /// `remote_account` is the account the caller means to talk to, learned
    /// from the contact and not from the bundle: the bundle is only accepted if
    /// its identity key hashes to exactly that [`AccountId`]. Without that
    /// binding, a bundle that Mallory generated and signed herself would be
    /// accepted for anyone. The bundle's prekey signatures are verified by
    /// libsignal here. The first [`Session::encrypt`] after this carries the key
    /// agreement.
    ///
    /// This form names the peer by account and device id only, so it cannot
    /// tell a reused device id from its revoked holder. A peer taken from a
    /// verified `DeviceList` uses [`Session::initiate_to_device`] (decision S2,
    /// ADR 0011 section 2.6); this one stays for callers that have no device
    /// list yet (`pigeon-core`'s skeleton flow) until they move over.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UntrustedIdentity`] if the bundle's identity key is not
    /// the one `remote_account` hashes from (nothing else is looked at then), or
    /// is non-canonical; [`CryptoError::InvalidBundle`] for a bundle whose
    /// signatures or keys do not verify; [`CryptoError::Internal`] otherwise.
    pub fn initiate(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        remote_account: &AccountId,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote_address = protocol_address(remote_account, remote.device_id())?;
        Self::initiate_at(
            own,
            own_device_id,
            remote_account,
            remote_address,
            remote,
            clock,
        )
    }

    /// Prepares the responder side from the private prekeys of the bundle that
    /// was published; the first message from `remote_device` of `remote_account`
    /// completes the handshake through [`Session::decrypt`].
    ///
    /// `remote_account` and `remote_device` come from the envelope the message
    /// arrived in. The identity key inside the first message must be the one
    /// `remote_account` hashes from; any other key is refused as untrusted.
    /// The private prekeys are consumed: a one-time prekey starts one session.
    /// Account-only addressing, as [`Session::initiate`]; the device-bound
    /// form is [`Session::accept_from_device`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the prekeys cannot be loaded.
    pub fn accept(
        own: &IdentityPrivateKey,
        prekeys: PrivatePrekeys,
        remote_account: &AccountId,
        remote_device: DeviceId,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote = protocol_address(remote_account, remote_device)?;
        Self::accept_at(own, prekeys, remote, clock)
    }

    /// Starts a session with the device `remote` names (PQXDH, initiator
    /// side), bound to that device's key (decision S2, ADR 0011 section 2.6).
    ///
    /// `remote` comes from a verified `DeviceList`
    /// ([`VerifiedDeviceList::active_device`]) and `bundle` from
    /// [`VerifiedDeviceBundle::verify`] for that same device: the type is the
    /// proof that the bundle was signed by the device key that is the active
    /// holder of the id. A bundle that did not come through that check
    /// (generated here, or read with [`PublicBundle::from_bytes`]) carries no
    /// such proof and cannot be passed: the identity key that signed its
    /// prekeys is also held by a revoked device of the same id (ADR 0014
    /// section 2.6, "the client refuses anything else"). The session's
    /// libsignal address includes a hash of the device key, so if the id is
    /// later reused by a new key, this session is never found for the new
    /// device.
    ///
    /// `one_time_prekey` is the one the node handed out, or `None` when its
    /// pool was empty (ADR 0014 section 2.7).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidBundle`] if `bundle` was verified for another
    /// device than `remote` (a different id, or the same id under another key:
    /// a bundle that went stale when the list changed) or `one_time_prekey` is
    /// not a canonical key; [`CryptoError::Internal`] otherwise.
    ///
    /// [`VerifiedDeviceList::active_device`]: crate::identity_records::device_list::VerifiedDeviceList::active_device
    /// [`VerifiedDeviceBundle::verify`]: crate::device_bundle::VerifiedDeviceBundle::verify
    pub fn initiate_to_device(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        remote: &RemoteDevice,
        bundle: &VerifiedDeviceBundle,
        one_time_prekey: Option<&OneTimePrekey>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        if bundle.device() != remote {
            return Err(CryptoError::InvalidBundle);
        }
        let public_bundle = bundle
            .public_bundle(one_time_prekey)
            .map_err(|error| match error {
                DirectoryError::InvalidKey => CryptoError::InvalidBundle,
                _ => CryptoError::Internal,
            })?;
        let remote_address = device_address(remote.account_id(), remote.key(), remote.device_id())?;
        Self::initiate_at(
            own,
            own_device_id,
            remote.account_id(),
            remote_address,
            &public_bundle,
            clock,
        )
    }

    /// Prepares the responder side for a first message from the device
    /// `remote` names, bound to that device's key (decision S2); otherwise as
    /// [`Session::accept`]. `remote` comes from the sender's verified
    /// `DeviceList`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the prekeys cannot be loaded.
    pub fn accept_from_device(
        own: &IdentityPrivateKey,
        prekeys: PrivatePrekeys,
        remote: &RemoteDevice,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote_address = device_address(remote.account_id(), remote.key(), remote.device_id())?;
        Self::accept_at(own, prekeys, remote_address, clock)
    }

    /// Encrypts `plaintext` for the remote device.
    ///
    /// The output is the framed ciphertext. Until the first reply is decrypted
    /// the initiator's messages are session-starting messages that repeat the
    /// key agreement material.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MessageTooLarge`] past [`MAX_PLAINTEXT_BYTES`];
    /// [`CryptoError::Internal`] if libsignal fails.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        let mut rng = AbortingRng;
        let now = self.clock.now();
        let message = run_ready(message_encrypt(
            plaintext,
            &self.remote,
            &self.local,
            &mut self.sessions,
            &mut self.identity,
            now,
            &mut rng,
        ))?
        .map_err(|error| map_protocol_error(&error))?;
        framing::frame(&message)
    }

    /// Decrypts a framed ciphertext from the remote device.
    ///
    /// The plaintext comes back in a [`Zeroizing`] buffer, wiped when dropped.
    /// A failed decryption leaves the session usable; a replayed message is
    /// refused.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MessageTooLarge`] past [`MAX_CIPHERTEXT_BYTES`];
    /// [`CryptoError::MalformedMessage`] if it does not parse;
    /// [`CryptoError::DuplicateMessage`] for a replay;
    /// [`CryptoError::UntrustedIdentity`] if the sender's identity changed;
    /// [`CryptoError::DecryptionFailed`] if it does not authenticate.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        let message = framing::unframe(ciphertext)?;
        let mut rng = AbortingRng;
        run_ready(decrypt_wrapped(&message, self, &mut rng))?
            .map_err(|error| map_protocol_error(&error))
    }

    /// The initiator steps once the remote address is fixed.
    fn initiate_at(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        remote_account: &AccountId,
        remote_address: ProtocolAddress,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        if AccountId::of(remote.identity_key()) != *remote_account {
            return Err(CryptoError::UntrustedIdentity);
        }
        let local = protocol_address(&AccountId::of(&own.public_key()?), own_device_id)?;
        let mut rng = AbortingRng;
        let registration_id = random_registration_id(&mut rng);
        let mut session = Self::empty(own, registration_id, local, remote_address, clock);

        let now = session.clock.now();
        run_ready(process_prekey_bundle(
            &session.remote,
            &session.local,
            &mut session.sessions,
            &mut session.identity,
            &remote.bundle,
            now,
            &mut rng,
        ))?
        .map_err(|error| map_protocol_error(&error))?;
        Ok(session)
    }

    /// The responder steps once the remote address is fixed.
    fn accept_at(
        own: &IdentityPrivateKey,
        prekeys: PrivatePrekeys,
        remote: ProtocolAddress,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let local = protocol_address(&AccountId::of(&own.public_key()?), prekeys.device_id)?;
        let PrivatePrekeys {
            registration_id,
            device_id: _,
            one_time,
            signed,
            kyber,
        } = prekeys;
        let mut session = Self::empty(own, registration_id, local, remote, clock);

        // Every one-time prekey the device holds: the first message names the
        // one it used, or none (ADR 0014 section 2.6, "Without a one-time prekey").
        for secret in &one_time {
            let record = secret.to_record()?;
            run_ready(session.pre_keys.save_pre_key(secret.id(), &record))?.map_err(internal)?;
        }
        let signed_record = signed.to_record()?;
        run_ready(
            session
                .signed_pre_keys
                .save_signed_pre_key(signed.id(), &signed_record),
        )?
        .map_err(internal)?;
        let kyber_record = kyber.to_record()?;
        run_ready(
            session
                .kyber_pre_keys
                .save_kyber_pre_key(kyber.id(), &kyber_record),
        )?
        .map_err(internal)?;
        Ok(session)
    }

    /// A session with empty stores and the local identity loaded.
    fn empty(
        own: &IdentityPrivateKey,
        registration_id: u32,
        local: ProtocolAddress,
        remote: ProtocolAddress,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            local,
            remote,
            clock,
            identity: LocalIdentityStore::new(own.duplicate(), registration_id),
            sessions: InMemSessionStore::new(),
            pre_keys: InMemPreKeyStore::new(),
            signed_pre_keys: InMemSignedPreKeyStore::new(),
            kyber_pre_keys: InMemKyberPreKeyStore::new(),
        }
    }
}

/// Runs libsignal's decrypt and wraps the plaintext in `Zeroizing` in the same
/// expression (ADR 0001 section 2.7 rule 5).
///
/// `rustfmt` is skipped on purpose: it would move `message_decrypt(` to its own
/// line, and `tests/source_rules.rs` checks that `Zeroizing::new(` is on the
/// same line as every call.
#[rustfmt::skip]
async fn decrypt_wrapped(
    message: &CiphertextMessage,
    session: &mut Session,
    rng: &mut (impl Rng + CryptoRng),
) -> Result<Zeroizing<Vec<u8>>, SignalProtocolError> {
    Ok(Zeroizing::new(message_decrypt(
        message,
        &session.remote,
        &session.local,
        &mut session.sessions,
        &mut session.identity,
        &mut session.pre_keys,
        &session.signed_pre_keys,
        &mut session.kyber_pre_keys,
        rng,
    ).await?))
}

fn random_registration_id(rng: &mut impl Rng) -> u32 {
    rng.random_range(1..=MAX_REGISTRATION_ID)
}

#[cfg(test)]
mod tests;
