// SPDX-License-Identifier: AGPL-3.0-only
//! A one-to-one libsignal session: PQXDH key agreement and the Double Ratchet
//! (spec §3.2, spike S1).
//!
//! The initiator builds a session from the peer's [`PublicBundle`]
//! ([`Session::initiate_with_registration_id`]); the responder builds one from the private halves of
//! the bundle it published ([`Session::accept`]) and the first message it
//! receives completes the handshake. Messages are framed with a one-byte type
//! tag (see `framing`) and travel as opaque bytes.
//!
//! All state is in memory, in stores implemented privately over libsignal's
//! store traits; persisting a session is the store card. No libsignal type
//! appears in this module's public signatures.
//!
//! **The guard and its one exemption (ADR 0011 section 2.6, I1 and V5).** A
//! device-bound session ([`Session::initiate_to_device_with_registration_id`],
//! [`Session::accept_from_device`], and the session `bind` returns) refuses
//! [`Session::encrypt`] on a session-starting state and [`Session::decrypt`] of a
//! `PreKeySignalMessage` with [`CryptoError::BindingRequired`]: such a message is
//! sealed with `session_binding` and opened with `UnboundFirstMessage` and
//! `bind`. The two account-only constructors ([`Session::accept`] and
//! [`Session::initiate_with_registration_id`]) are exempt, because they have no
//! device key to sign or verify a binding with and the linking flow opens its
//! provisioning message through one of them. They are the only way around the
//! guard (a test pins that), and they go away with the removal slice of PS-438.

use std::sync::Arc;

use libsignal_protocol::{
    CiphertextMessage, InMemKyberPreKeyStore, InMemPreKeyStore, InMemSessionStore,
    InMemSignedPreKeyStore, ProtocolAddress, message_encrypt,
};
use pigeon_proto::directory::OneTimePrekey;
use zeroize::Zeroizing;

use crate::account::AccountId;
use crate::address::{device_address, protocol_address};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_bundle::VerifiedDeviceBundle;
use crate::error::{CryptoError, DirectoryError, map_protocol_error};
use crate::framing;
use crate::identity::IdentityPrivateKey;
use crate::identity_records::device_list::RemoteDevice;
use crate::identity_store::LocalIdentityStore;
use crate::prekeys::{PrivatePrekeys, PublicBundle};
use crate::random::AbortingRng;
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;
use addressing::Addressing;
use binding::Initiation;
use decrypt::decrypt_wrapped;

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
    /// Set only by [`Session::initiate_to_device_with_registration_id`]: whom
    /// this device started the session with (CB1 rule I1).
    initiation: Option<Initiation>,
    /// Whether the plain `encrypt` and `decrypt` enforce CB1 (see [`Addressing`]).
    addressing: Addressing,
}

impl Session {
    /// Prepares the responder side from the private prekeys of the bundle that
    /// was published; the first message from `remote_device` of `remote_account`
    /// completes the handshake through [`Session::decrypt`].
    ///
    /// `remote_account` and `remote_device` come from the envelope the message
    /// arrived in. The identity key inside the first message must be the one
    /// `remote_account` hashes from; any other key is refused as untrusted.
    /// The private prekeys are only borrowed: the session copies the records
    /// it needs, so a first message that fails to open (garbled, replayed or
    /// forged) leaves the held set intact. A one-time prekey starts one
    /// session, and removing the spent one is the caller's step after a
    /// successful open (`PrivatePrekeys::remove_one_time_prekey`).
    /// Account-only addressing, as [`Session::initiate_with_registration_id`];
    /// the device-bound form is [`Session::accept_from_device`].
    ///
    /// **No session binding.** A first message opened through this session
    /// skips rules V1 to V5 of ADR 0011 section 2.6: nothing proves which device
    /// started the state. This account-only form is exempt from the
    /// refusal of [`Session::decrypt`] (it has no device key to bind with, and
    /// the linking flow opens its provisioning message through it) until the
    /// removal slice of PS-438 drops it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the prekeys cannot be loaded.
    pub fn accept(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        remote_account: &AccountId,
        remote_device: DeviceId,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote = protocol_address(remote_account, remote_device)?;
        Ok(Self::accept_at(own, prekeys, remote, clock)?.account_only())
    }

    /// Prepares the responder side for a first message from the device
    /// `remote` names, bound to that device's key (decision S2); otherwise as
    /// [`Session::accept`]. `remote` comes from the sender's verified
    /// `DeviceList`.
    ///
    /// First messages go through `session::first_message::UnboundFirstMessage`;
    /// the session this returns refuses a `PreKeySignalMessage` in
    /// [`Session::decrypt`] ([`CryptoError::BindingRequired`]).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the prekeys cannot be loaded.
    pub fn accept_from_device(
        own: &IdentityPrivateKey,
        prekeys: &PrivatePrekeys,
        remote: &RemoteDevice,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote_address = device_address(remote.account_id(), remote.key(), remote.device_id())?;
        Self::accept_at(own, prekeys, remote_address, clock)
    }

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
    /// `registration_id` is the device's own (spec §3.2): created once, kept
    /// with the device state and announced in every session the device starts.
    ///
    /// This form names the peer by account and device id only, so it cannot
    /// tell a reused device id from its revoked holder. A peer taken from a
    /// verified `DeviceList` uses [`Session::initiate_to_device_with_registration_id`]
    /// (decision S2, ADR 0011 section 2.6); this one stays for callers that
    /// have no device list yet (`pigeon-core`'s skeleton flow) until they move
    /// over.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UntrustedIdentity`] if the bundle's identity key is not
    /// the one `remote_account` hashes from (nothing else is looked at then), or
    /// is non-canonical; [`CryptoError::InvalidBundle`] for a bundle whose
    /// signatures or keys do not verify; [`CryptoError::Internal`] otherwise.
    pub fn initiate_with_registration_id(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote_account: &AccountId,
        remote: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let remote_address = protocol_address(remote_account, remote.device_id())?;
        let session = Self::initiate_at(
            own,
            own_device_id,
            registration_id,
            remote_account,
            remote_address,
            remote,
            clock,
        )?;
        Ok(session.account_only())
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
    /// pool was empty (ADR 0014 section 2.7). `registration_id` is the
    /// device's own (spec §3.2), as in
    /// [`Session::initiate_with_registration_id`].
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
    pub fn initiate_to_device_with_registration_id(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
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
        let mut session = Self::initiate_at(
            own,
            own_device_id,
            registration_id,
            remote.account_id(),
            remote_address,
            &public_bundle,
            clock,
        )?;
        session.initiation = Some(Initiation {
            responder: *remote,
            own_account: AccountId::of(&own.public_key()?),
            own_device: own_device_id,
        });
        Ok(session)
    }

    /// Encrypts `plaintext` for the remote device.
    ///
    /// The output is the framed ciphertext. Until the first reply is decrypted
    /// the initiator's messages are session-starting messages that repeat the
    /// key agreement material.
    ///
    /// A device-bound session whose current state is still session-starting
    /// does not seal here: such a message must carry the CB1 binding (rules I1
    /// to I4 of ADR 0011 section 2.6), so it goes through
    /// [`Session::session_binding`] and `PendingBinding::seal`. Once the state
    /// has decrypted a reply, and for a state the peer started, this is the
    /// call. The account-only form (see [`Session::accept`]) is exempt.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MessageTooLarge`] past [`MAX_PLAINTEXT_BYTES`];
    /// [`CryptoError::BindingRequired`] for a session-starting state of a
    /// device-bound session (nothing is encrypted);
    /// [`CryptoError::Internal`] if libsignal fails.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        self.refuse_unbound_start()?;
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
    /// A device-bound session refuses a `PreKeySignalMessage` here, also one
    /// that continues a known state: it could start or replace a state without
    /// a verified binding (rule V5 of ADR 0011 section 2.6). Every such
    /// message goes through `session::first_message::UnboundFirstMessage` and
    /// `bind`. The account-only form (see [`Session::accept`]) is exempt.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MessageTooLarge`] past [`MAX_CIPHERTEXT_BYTES`];
    /// [`CryptoError::MalformedMessage`] if it does not parse;
    /// [`CryptoError::BindingRequired`] for a `PreKeySignalMessage` on a
    /// device-bound session (the session is untouched);
    /// [`CryptoError::DuplicateMessage`] for a replay;
    /// [`CryptoError::UntrustedIdentity`] if the sender's identity changed;
    /// [`CryptoError::DecryptionFailed`] if it does not authenticate.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        let message = framing::unframe(ciphertext)?;
        self.refuse_unbound_prekey(&message)?;
        let mut rng = AbortingRng;
        run_ready(decrypt_wrapped(&message, self, &mut rng))?
            .map_err(|error| map_protocol_error(&error))
    }
}

/// Whether a framed ciphertext is a session-starting message (a
/// `PreKeySignalMessage`), read without decrypting.
///
/// The receiver routes on it: a session-starting message goes through
/// `first_message::UnboundFirstMessage` and `bind` whoever sent it, any other
/// message through the session of its sender (ADR 0011 section 2.6, V5). The
/// bytes go through the same `framing::unframe` as [`Session::decrypt`].
///
/// # Errors
///
/// [`CryptoError::MessageTooLarge`] past [`MAX_CIPHERTEXT_BYTES`], checked
/// before anything is parsed; [`CryptoError::MalformedMessage`] if the bytes do
/// not parse.
pub fn starts_session(ciphertext: &[u8]) -> Result<bool, CryptoError> {
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(CryptoError::MessageTooLarge);
    }
    Ok(matches!(
        framing::unframe(ciphertext)?,
        CiphertextMessage::PreKeySignalMessage(_)
    ))
}

/// The one-time prekey id a first message names, read without decrypting.
///
/// A first message is the framed ciphertext a session seals while the key
/// agreement is still pending. The receive flow reads the id
/// before opening it, then drops the spent prekey with
/// `PrivatePrekeys::remove_one_time_prekey`: libsignal does not report which
/// one it used. `None` means the sender used no one-time prekey (ADR 0014
/// section 2.6, "Without a one-time prekey").
///
/// Nothing is decrypted and no key is touched: the bytes go through the same
/// `framing::unframe` as [`Session::decrypt`], which hands them to libsignal's
/// own `PreKeySignalMessage` parser, and only the id field is read. The id is
/// whatever the sender wrote; it is not known to name a prekey this device
/// holds until it is looked up.
///
/// # Errors
///
/// [`CryptoError::MessageTooLarge`] past [`MAX_CIPHERTEXT_BYTES`], checked
/// before anything is parsed; [`CryptoError::MalformedMessage`] if the bytes do
/// not parse, or parse as a ratchet message, which starts no session and so
/// names no prekey.
pub fn first_message_one_time_prekey_id(ciphertext: &[u8]) -> Result<Option<u32>, CryptoError> {
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(CryptoError::MessageTooLarge);
    }
    match framing::unframe(ciphertext)? {
        CiphertextMessage::PreKeySignalMessage(message) => Ok(message.pre_key_id().map(u32::from)),
        _ => Err(CryptoError::MalformedMessage),
    }
}

mod addressing;
pub mod binding;
mod decrypt;
pub mod first_message;
mod handshake;

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod registration_id_tests;
#[cfg(test)]
mod tests;
