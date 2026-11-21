// SPDX-License-Identifier: AGPL-3.0-only
//! A one-to-one libsignal session: PQXDH key agreement and the Double Ratchet
//! (spec §3.2, spike S1).
//!
//! The initiator builds a session from the verified bundle of one device
//! ([`Session::initiate_to_device_with_registration_id`]); the responder builds
//! one from the private halves of the bundle it published
//! ([`Session::accept_from_device`]) and the first message it receives completes
//! the handshake. Messages are framed with a one-byte type tag (see `framing`)
//! and travel as opaque bytes.
//!
//! While it is used a session's state is in memory, in stores implemented
//! privately over libsignal's store traits. `record` is its stored form and
//! `provenance` says whether it may send a secret (ADR 0011 section 2.6, R1 to
//! R3). No libsignal type appears in this module's public signatures.
//!
//! **The guard (ADR 0011 section 2.6, I1 and V5).** Every session is bound to
//! the key of its remote device. [`Session::encrypt`] refuses a session-starting
//! state and [`Session::decrypt`] a `PreKeySignalMessage` with
//! [`CryptoError::BindingRequired`]: such a message is sealed with
//! `session_binding` and opened with `UnboundFirstMessage` and `bind`. There is
//! no constructor that names a remote device by account and device id only, so
//! there is no exemption to forget (the account-only constructors are gone).
//! The linking provisioning is bound too, through [`linking`] (ADR 0025
//! section 2.8.1).

use std::sync::Arc;

use libsignal_protocol::{
    CiphertextMessage, InMemKyberPreKeyStore, InMemPreKeyStore, InMemSignedPreKeyStore,
    ProtocolAddress, message_encrypt,
};
use zeroize::Zeroizing;

// The unit tests of this module reach `device_address` through `use super::*`.
#[cfg(test)]
use crate::address::device_address;
use crate::address::protocol_address;
use crate::clock::Clock;
use crate::error::{CryptoError, map_protocol_error};
use crate::framing;
use crate::identity::IdentityPrivateKey;
use crate::identity_records::AccountKeys;
#[cfg(test)]
use crate::identity_records::device_list::RemoteDevice;
use crate::keys::store::LocalIdentityStore;
use crate::prekeys::PrivatePrekeys;
use crate::random::AbortingRng;
use crate::ready::run_ready;
#[cfg(test)]
use crate::{device::DeviceId, registration_id::RegistrationId};
use addressing::GuardedSessions;
use binding::Initiation;
use decrypt::{KyberPreKeys, decrypt_wrapped};
use peer::{SessionPeer, own_account};
use provenance::Provenance;
use record::StoredSnapshot;

/// The largest stored mailbox blob of `docs/architecture/v1-design.md` §4.5
/// ("Everything is padded to fixed sizes: 4, 16, 64 or 256 KiB"). The buckets
/// are sizes of the blob the node stores, so a whole session ciphertext, with
/// its padding header, must fit inside it.
const LARGEST_MAILBOX_BLOB_BYTES: usize = 256 * 1024;

/// Room reserved inside the largest mailbox blob for everything that is not
/// plaintext: the one-byte type tag of `framing`, libsignal's message framing
/// and, in a session-starting message, the PQXDH material (the ML-KEM-1024
/// ciphertext is 1568 bytes), plus the header of the padding scheme that fills
/// the blob up to its bucket.
///
/// The 4 KiB comes from `docs/architecture/v1-design.md` §1, row "Mailbox
/// padding buckets" ("the largest plaintext of one message is 256 KiB minus
/// the ciphertext overhead"), together with the largest padded size of
/// 258 048 bytes in §3.11.2 (and §3.8.7): 256 KiB - 258 048 bytes = 4 KiB.
///
/// `tests/it/session.rs` measures a real session-starting message and a real
/// ratchet message against this reserve and checks that a part of it stays
/// free for the padding header.
pub const CIPHERTEXT_OVERHEAD_BYTES: usize = 4 * 1024;

/// Largest plaintext one message may carry: the largest mailbox blob of spec
/// §4.5 minus [`CIPHERTEXT_OVERHEAD_BYTES`] (256 KiB - 4 KiB = 258 048 bytes),
/// so that the largest plaintext still fits one 256 KiB blob after framing,
/// libsignal overhead and the padding header. Source:
/// `docs/architecture/v1-design.md` §1, row "Mailbox padding buckets" ("the
/// largest plaintext of one message is 256 KiB minus the ciphertext
/// overhead"), and the largest padded size of 258 048 bytes in §3.11.2.
/// Padding itself is the caller's job.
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
/// still rebuilt per call and never stored (see `keys::store`). The copy
/// lives exactly as long as the `Session`.
pub struct Session {
    local: ProtocolAddress,
    remote: ProtocolAddress,
    clock: Arc<dyn Clock>,
    identity: LocalIdentityStore,
    sessions: GuardedSessions,
    pre_keys: InMemPreKeyStore,
    signed_pre_keys: InMemSignedPreKeyStore,
    /// Empty in every product session: a session-starting message opens only
    /// through `first_message`, whose Kyber store asks the seen-base-key port
    /// (`seen_base_key`); [`Session::decrypt`] refuses one before libsignal.
    kyber_pre_keys: InMemKyberPreKeyStore,
    /// Whom this device started the session with (CB1 rule I1). Set by
    /// [`Session::initiate_to_device_with_registration_id`], by
    /// [`Session::start_new_state`] and by the linking initiator, and restored
    /// by [`Session::import_record`] only for a record whose provenance is
    /// send-ready. A copy of a held session carries it over. A responder
    /// session, or one imported from a record that is not send-ready, has none.
    initiation: Option<Initiation>,
    /// Whether this session may send a secret (CB1 rule R2).
    provenance: Provenance,
    /// The stored record this session descends from (`Session::commit_record`).
    stored_snapshot: StoredSnapshot,
}

impl Session {
    /// Prepares the responder side from the private prekeys of the bundle that
    /// was published, for a first message from the device `remote` names, bound
    /// to that device's key (decision S2). `remote` comes from the sender's
    /// verified `DeviceList` with its account's verified keys; the identity key
    /// inside the first message must be exactly `remote`'s key. `own_keys` are
    /// this account's keys (`RecordSigner::new` over the own seed pair). The
    /// private prekeys are only borrowed: the
    /// session copies the records it needs, so a first message that fails to
    /// open (garbled, replayed or forged) leaves the held set intact. A
    /// one-time prekey starts one session, and removing the spent one is the
    /// caller's step after a successful open
    /// (`PrivatePrekeys::remove_one_time_prekey`).
    ///
    /// First messages go through `session::first_message::UnboundFirstMessage`;
    /// the session this returns refuses a `PreKeySignalMessage` in
    /// [`Session::decrypt`] ([`CryptoError::BindingRequired`]).
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnpairedIdentityKeys`] if `own_keys` are not the keys of
    /// `own`; [`CryptoError::Internal`] if the prekeys cannot be loaded.
    pub fn accept_from_device(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        prekeys: &PrivatePrekeys,
        remote: &SessionPeer,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        let local = protocol_address(&own_account(own, own_keys)?, prekeys.device_id)?;
        Self::accept_at(
            own,
            prekeys,
            local,
            remote.address()?,
            *remote.identity_key(),
            clock,
        )
    }

    /// Encrypts `plaintext` for the remote device.
    ///
    /// The output is the framed ciphertext. Until the first reply is decrypted
    /// the initiator's messages are session-starting messages that repeat the
    /// key agreement material.
    ///
    /// A session whose current state is still session-starting does not seal
    /// here: such a message must carry the CB1 binding (rules I1 to I4 of ADR
    /// 0011 section 2.6), so it goes through [`Session::session_binding`] and
    /// `PendingBinding::seal`. Once the state has decrypted a reply, and for a
    /// state the peer started, this is the call. A session that holds no record
    /// yet (accepted from a device, no first message bound into it) has no state
    /// to seal with and is not send-ready. Both refusals come before libsignal
    /// is touched, so nothing advances.
    ///
    /// This call does not read the provenance: a secret goes through
    /// `SecretPayload::encrypt`, which does, and the send rule for every other
    /// message is the sdk's (ADR 0011 section 2.6, R4).
    ///
    /// # Errors
    ///
    /// [`CryptoError::MessageTooLarge`] past [`MAX_PLAINTEXT_BYTES`];
    /// [`CryptoError::SessionNotSendReady`] for a session that holds no record
    /// yet (nothing is encrypted and no record is written);
    /// [`CryptoError::BindingRequired`] for a session-starting state (nothing
    /// is encrypted and the record is unchanged);
    /// [`CryptoError::UntrustedIdentity`] if libsignal no longer trusts the
    /// remote identity key of the state;
    /// [`CryptoError::SessionBelowFloor`] if the advanced state is below the
    /// post-quantum floor (nothing is stored);
    /// [`CryptoError::Internal`] for any other failure of libsignal, of the
    /// session store or of the random source.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        self.refuse_unless_sealable()?;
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
    /// A session refuses a `PreKeySignalMessage` here, also one that continues
    /// a known state: it could start or replace a state without a verified
    /// binding (rule V5 of ADR 0011 section 2.6). Every such message goes
    /// through `session::first_message::UnboundFirstMessage` and `bind`. The
    /// refusal comes before any libsignal state work.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MessageTooLarge`] past [`MAX_CIPHERTEXT_BYTES`];
    /// [`CryptoError::MalformedMessage`] if it does not parse;
    /// [`CryptoError::BindingRequired`] for a `PreKeySignalMessage` (the
    /// session is untouched);
    /// [`CryptoError::DuplicateMessage`] for a replay;
    /// [`CryptoError::UntrustedIdentity`] if the sender's identity changed;
    /// [`CryptoError::DecryptionFailed`] if it does not authenticate.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        let message = framing::unframe(ciphertext)?;
        Self::refuse_unbound_prekey(&message)?;
        run_ready(decrypt_wrapped(&message, self, KyberPreKeys::Own))?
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
mod floor;
mod handshake;
pub mod linking;
pub mod peer;
pub mod provenance;
pub mod record;
pub mod seen_base_key;
pub mod start;
pub mod stored;

#[cfg(test)]
mod error_class_tests;
#[cfg(test)]
mod fixture;
#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod registration_id_tests;
#[cfg(test)]
mod tests;
