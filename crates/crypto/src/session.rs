// SPDX-License-Identifier: AGPL-3.0-only
//! A one-to-one libsignal session: PQXDH key agreement and the Double Ratchet
//! (spec section 3.2, spike S1). The initiator builds it from the verified
//! bundle of one device ([`Session::initiate_to_device_with_registration_id`]),
//! the responder from the private halves it published, by opening a first
//! message ([`first_message::UnboundFirstMessage`]); messages carry a one-byte
//! type tag (`framing`).
//!
//! `record` is the stored form, `provenance` says whether it may send a secret
//! (ADR 0011 section 2.6, R1 to R3); no libsignal type is public. The guard (I1
//! and V5): every session is bound to its remote device key;
//! [`Session::encrypt`] refuses a session-starting state and
//! [`Session::decrypt`] a `PreKeySignalMessage` with
//! [`CryptoError::BindingRequired`]; no constructor names a remote device by
//! account and device id only. Linking is bound too ([`linking`]). Notes: ADR
//! 0011 section 2.6.8, `session.rs`.

use std::sync::Arc;

use zeroize::Zeroizing;

// The unit tests of this module reach `device_address` through `use super::*`.
#[cfg(test)]
use crate::address::device_address;
use crate::clock::Clock;
use crate::error::{CryptoError, internal, keys_error};
use crate::framing;
#[cfg(test)]
use crate::identity_records::device_list::RemoteDevice;
use crate::random::AbortingRng;
#[cfg(test)]
use crate::{device::DeviceId, registration_id::RegistrationId};
use binding::Initiation;
use pigeon_keys::message::SignalPreKeyMessage;
use pigeon_keys::session_cipher;
use pigeon_keys::session_record::SignalSessionRecord;
use pigeon_keys::session_store::{
    GuardedSessionStore, SessionKyberPreKeys, SessionPreKeys, SessionSignedPreKeys, SignalAddress,
};
use pigeon_keys::store::LocalIdentityStore;
use provenance::Provenance;
use record::StoredSnapshot;
use seen_base_key::BASE_KEY_BYTES;

/// The largest stored mailbox blob of ADR 0021 section 2.0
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
/// The 4 KiB comes from ADR 0021 section 10, row "Mailbox padding buckets"
/// ("the largest plaintext of one message is 256 KiB minus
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
/// ADR 0021 section 10, row "Mailbox padding buckets" ("the
/// largest plaintext of one message is 256 KiB minus the ciphertext
/// overhead"), and the largest padded size of 258 048 bytes in §3.11.2.
/// Padding itself is the caller's job.
pub const MAX_PLAINTEXT_BYTES: usize = LARGEST_MAILBOX_BLOB_BYTES - CIPHERTEXT_OVERHEAD_BYTES;

/// Largest ciphertext [`Session::decrypt`] looks at, the largest mailbox blob
/// (`MAX_PLAINTEXT_BYTES + CIPHERTEXT_OVERHEAD_BYTES`); larger input is refused
/// before it is parsed (network input is size-limited first).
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
/// identity store for the key pair on every one, so the session keeps a locked
/// copy of the 32-byte
/// [`IdentityPrivateKey`](crate::identity::IdentityPrivateKey)
/// (a `CurvePrivateKey` in its identity store, wiped when the session is
/// dropped). That is the cache form
/// rule 3 allows ("cache the 32-byte `IdentityPrivateKey`, never libsignal
/// types"); the libsignal pair is still rebuilt per call and never stored (see
/// `pigeon_keys::store`). The copy lives exactly as long as the `Session`.
pub struct Session {
    local: SignalAddress,
    remote: SignalAddress,
    clock: Arc<dyn Clock>,
    identity: LocalIdentityStore,
    /// Writes only records that meet the session floor (`floor`).
    sessions: GuardedSessionStore,
    pre_keys: SessionPreKeys,
    signed_pre_keys: SessionSignedPreKeys,
    /// Empty in every product session: a session-starting message opens only
    /// through `first_message`, whose Kyber store asks the seen-base-key port
    /// (`seen_base_key`); [`Session::decrypt`] refuses one before libsignal.
    kyber_pre_keys: SessionKyberPreKeys,
    /// Whom this device started the session with (CB1 rule I1). Set by
    /// [`Session::initiate_to_device_with_registration_id`], by
    /// [`Session::start_new_state`] and by the linking initiator, and restored
    /// by [`Session::import_stored`] only for a record whose provenance is
    /// send-ready. A copy of a held session carries it over. A responder
    /// session, or one imported from a record that is not send-ready, has none.
    initiation: Option<Initiation>,
    /// Whether this session may send a secret (CB1 rule R2).
    provenance: Provenance,
    /// The stored record this session descends from (`Session::commit_record`).
    stored_snapshot: StoredSnapshot,
    /// The one draw path of every libsignal call of this session (ADR 0013
    /// section 3.5); a unit type, held so the stores can borrow it.
    rng: AbortingRng,
}

impl Session {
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
    /// yet (the responder step ran and no first message was opened yet) has no
    /// state to seal with and is not send-ready. Both refusals come before
    /// libsignal is touched, so nothing advances.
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
        let now = self.clock.now();
        let sealed =
            session_cipher::encrypt(plaintext, &mut self.stores(), now).map_err(keys_error)?;
        framing::frame(&sealed)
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
        Self::refuse_unbound_prekey(message.starts_session())?;
        pigeon_keys::decrypt::decrypt(&message, &mut self.stores()).map_err(keys_error)
    }

    /// The base key of the current state in its one canonical encoding (ADR 0001 section 2.9):
    /// public data that names the state. Right after an encryption it is the key of the state the
    /// message was sealed on.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the session holds no record, its record has no current state
    /// or the stored key is not in canonical form.
    pub fn current_base_key(&self) -> Result<[u8; BASE_KEY_BYTES], CryptoError> {
        let record = self
            .sessions
            .load_record(&self.remote)
            .map_err(keys_error)?
            .ok_or(CryptoError::Internal)?;
        base_key_of(&record)
    }
}

/// The base key of the current state of `record`, through the canonical parser. No current state
/// and a key that is not canonical are errors.
fn base_key_of(record: &SignalSessionRecord) -> Result<[u8; BASE_KEY_BYTES], CryptoError> {
    let base_key = record
        .alice_base_key()
        .map_err(internal)?
        .ok_or(CryptoError::Internal)?;
    Ok(base_key.serialize())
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
    Ok(framing::unframe(ciphertext)?.starts_session())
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
    SignalPreKeyMessage::of(framing::unframe(ciphertext)?)
        .map(|message| message.pre_key_id())
        .ok_or(CryptoError::MalformedMessage)
}

mod addressing;
pub mod binding;
pub mod first_message;
mod floor;
mod handshake;
pub mod linking;
pub mod peer;
pub mod provenance;
pub mod record;
pub mod seen_base_key;
pub mod send_ready;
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
