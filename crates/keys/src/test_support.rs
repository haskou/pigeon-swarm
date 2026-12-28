// SPDX-License-Identifier: AGPL-3.0-only
//! Test helpers that need libsignal, so no test outside this crate names it.
//! They take and return bytes and Pigeon types only. Compiled for the unit
//! tests of this crate and, with the `test-support` feature, for the tests of
//! `pigeon-crypto`; absent from a product build.
//!
//! Every fallible helper returns a `Result` or an `Option`: the test that
//! calls it decides how to fail.

use std::time::SystemTime;

use libsignal_protocol::{
    GenericSignedPreKey as _, InMemSessionStore, KeyPair, PrivateKey, PublicKey, SessionStore as _,
    SessionUsabilityRequirements, kem, message_decrypt, process_prekey_bundle,
};
use pigeon_crypto_base::secret::Secret;
use rand09::CryptoRng;
use zeroize::Zeroizing;

use crate::aead::{KEY_LEN, ObjectKey};
use crate::bundle::SignalPreKeyBundle;
use crate::curve::{
    CurvePublicKey, GROUP_ORDER_LE, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
use crate::error::{KeysError, internal};
use crate::kem::ML_KEM_1024_KEY_TYPE;
use crate::kyber_store::HeldKyberPreKeys;
use crate::message::SignalCiphertext;
use crate::ready::run_ready;
use crate::session_record::SignalSessionRecord;
use crate::session_store::{SessionPreKeys, SessionSignedPreKeys, SessionStores};
use crate::signal_error::map_protocol_error;

/// The same signature with `s + L` in place of `s` (the sign bit kept): the
/// second encoding libsignal alone accepts. `None` if the scalar is not below
/// `L`, so the sum would not stay below `2^253`.
#[must_use]
pub fn with_group_order_added(signature: &[u8; SIGNATURE_LEN]) -> Option<[u8; SIGNATURE_LEN]> {
    let sign_bit = signature[63] & 0b1000_0000;
    let mut out = *signature;
    out[63] &= 0b0111_1111;
    let mut carry = 0_u16;
    for (byte, order_byte) in out[32..].iter_mut().zip(GROUP_ORDER_LE) {
        let sum = u16::from(*byte) + u16::from(order_byte) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    if carry != 0 || out[63] & 0b1110_0000 != 0 {
        return None;
    }
    out[63] |= sign_bit;
    Some(out)
}

/// The public key of a fresh libsignal pair drawn from `rng`, through the
/// canonical parser.
///
/// # Errors
///
/// [`KeysError::Internal`] if the parser refuses libsignal's own output.
pub fn real_curve_public_key<R: CryptoRng>(rng: &mut R) -> Result<CurvePublicKey, KeysError> {
    let pair = KeyPair::generate(rng);
    CurvePublicKey::from_serialized(&pair.public_key.serialize()).map_err(internal)
}

/// The serialized private scalar of a fresh Curve25519 pair drawn from `rng`.
#[must_use]
pub fn real_curve_private_bytes<R: CryptoRng>(rng: &mut R) -> Vec<u8> {
    KeyPair::generate(rng).private_key.serialize()
}

/// The serialized public key of a fresh Curve25519 pair drawn from `rng`.
#[must_use]
pub fn real_curve_public_bytes<R: CryptoRng>(rng: &mut R) -> Vec<u8> {
    KeyPair::generate(rng).public_key.serialize().to_vec()
}

/// The serialized public key of a fresh ML-KEM-1024 pair drawn from `rng`.
#[must_use]
pub fn real_kem_public_key_bytes<R: CryptoRng>(rng: &mut R) -> Vec<u8> {
    kem::KeyPair::generate(kem::KeyType::MLKEM1024, rng)
        .public_key
        .serialize()
        .to_vec()
}

/// The serialized public and secret key of a fresh ML-KEM-1024 pair drawn
/// from `rng`.
#[must_use]
pub fn real_kem_pair_bytes<R: CryptoRng>(rng: &mut R) -> (Vec<u8>, Vec<u8>) {
    let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, rng);
    (
        pair.public_key.serialize().to_vec(),
        pair.secret_key.serialize().to_vec(),
    )
}

/// The serialized public and secret key of a fresh round-3 `Kyber1024` pair
/// (type byte `0x08`) drawn from `rng`, which libsignal always builds and
/// reads: the negative fixture of every KEM entry point (ADR 0012 section 4).
/// No product path accepts it.
#[must_use]
pub fn real_kyber1024_pair_bytes<R: CryptoRng>(rng: &mut R) -> (Vec<u8>, Vec<u8>) {
    let pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
    (
        pair.public_key.serialize().to_vec(),
        pair.secret_key.serialize().to_vec(),
    )
}

/// The shared secret that libsignal decapsulates from `ciphertext`, the 1568
/// bytes of FIPS 203, with the serialized ML-KEM-1024 `secret_key` (type byte
/// first). A changed ciphertext of that length gives the implicit-rejection
/// secret, not an error.
///
/// # Errors
///
/// [`KeysError::Internal`] for a key or a ciphertext libsignal does not read.
pub fn decapsulated_secret(
    secret_key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeysError> {
    let secret_key = kem::SecretKey::deserialize(secret_key).map_err(internal)?;
    let typed = [&[ML_KEM_1024_KEY_TYPE], ciphertext].concat();
    let shared = secret_key
        .decapsulate(&typed.into_boxed_slice())
        .map_err(internal)?;
    Ok(Zeroizing::new(shared.into_vec()))
}

/// Whether libsignal alone verifies `signature` under the canonical key `key`,
/// without the canonical-scalar check of [`CurvePublicKey::verify_xeddsa`]: it
/// shows that a malleated signature really is a second encoding libsignal
/// accepts. `false` for a key the canonical parser refuses.
#[must_use]
pub fn libsignal_accepts(key: &[u8], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    CurvePublicKey::from_serialized(key)
        .ok()
        .and_then(|key| key.to_libsignal_key().ok())
        .is_some_and(|key| key.verify_signature(message, signature))
}

/// Whether libsignal's `AccountEntropyPool` parser accepts `text`, the
/// reference of the seed normalizer (ADR 0001 section 2.2).
#[must_use]
pub fn libsignal_reads_pool(text: &str) -> bool {
    text.parse::<libsignal_account_keys::AccountEntropyPool>()
        .is_ok()
}

/// Whether libsignal alone reads `key` (whatever its encoding) and verifies
/// `signature` under it: it shows that an aliased key really verifies.
/// `false` for bytes libsignal does not read.
#[must_use]
pub fn libsignal_reads_and_verifies(
    key: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    PublicKey::deserialize(key).is_ok_and(|key| key.verify_signature(message, signature))
}

/// The public key libsignal derives from the private scalar `scalar`.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal cannot derive it.
pub fn libsignal_public_key_of(
    scalar: &[u8; PRIVATE_KEY_LEN],
) -> Result<[u8; PUBLIC_KEY_LEN], KeysError> {
    let public = PrivateKey::deserialize(scalar)
        .and_then(|private| private.public_key())
        .map_err(internal)?;
    <[u8; PUBLIC_KEY_LEN]>::try_from(&*public.serialize()).map_err(internal)
}

/// The scalar as libsignal clamps it when it reads the 32 bytes.
///
/// # Errors
///
/// [`KeysError::Internal`] if `scalar` is not 32 bytes.
pub fn clamped_scalar(scalar: &[u8]) -> Result<[u8; PRIVATE_KEY_LEN], KeysError> {
    let private = PrivateKey::deserialize(scalar).map_err(internal)?;
    <[u8; PRIVATE_KEY_LEN]>::try_from(private.serialize().as_slice()).map_err(internal)
}

/// What a prekey record holds, as libsignal reads it back: id, creation time
/// (`0` for a one-time prekey, whose record has none), signature (empty for a
/// one-time prekey), public and private halves.
#[derive(Debug, PartialEq, Eq)]
pub struct RecordView {
    /// The record id.
    pub id: u32,
    /// The creation time in epoch milliseconds.
    pub created_millis: u64,
    /// The identity key's signature over the public half.
    pub signature: Vec<u8>,
    /// The serialized public half.
    pub public: Vec<u8>,
    /// The serialized private half.
    pub private: Vec<u8>,
}

/// The record `store` holds under the one-time prekey `id`, if any.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal cannot read the record.
pub fn one_time_record(store: &SessionPreKeys, id: u32) -> Result<Option<RecordView>, KeysError> {
    let Some(record) = store.record(id) else {
        return Ok(None);
    };
    let pair = record.key_pair().map_err(internal)?;
    Ok(Some(RecordView {
        id: u32::from(record.id().map_err(internal)?),
        created_millis: 0,
        signature: Vec::new(),
        public: pair.public_key.serialize().to_vec(),
        private: pair.private_key.serialize(),
    }))
}

/// The record `store` holds under the signed prekey `id`, if any.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal cannot read the record.
pub fn signed_record(
    store: &SessionSignedPreKeys,
    id: u32,
) -> Result<Option<RecordView>, KeysError> {
    let Some(record) = store.record(id) else {
        return Ok(None);
    };
    let pair = record.key_pair().map_err(internal)?;
    Ok(Some(RecordView {
        id: u32::from(record.id().map_err(internal)?),
        created_millis: record.timestamp().map_err(internal)?.epoch_millis(),
        signature: record.signature().map_err(internal)?,
        public: pair.public_key.serialize().to_vec(),
        private: pair.private_key.serialize(),
    }))
}

/// The record `store` holds under the Kyber prekey `id`, if any.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal cannot read the record.
pub fn kyber_record<C>(
    store: &HeldKyberPreKeys<C>,
    id: u32,
) -> Result<Option<RecordView>, KeysError> {
    let Some(record) = store.record(id) else {
        return Ok(None);
    };
    let pair = record.key_pair().map_err(internal)?;
    Ok(Some(RecordView {
        id: u32::from(record.id().map_err(internal)?),
        created_millis: record.timestamp().map_err(internal)?.epoch_millis(),
        signature: record.signature().map_err(internal)?,
        public: pair.public_key.serialize().to_vec(),
        private: pair.secret_key.serialize().to_vec(),
    }))
}

/// The bytes of a history object key, for the tests that compare a derived
/// key with a vector file.
#[must_use]
pub fn object_key_bytes(key: &ObjectKey) -> &[u8; KEY_LEN] {
    key.0.expose()
}

/// The history object key of `secret`, taken by value: the key a test chooses to
/// seal an object under, for the tests that build objects from a vector recipe
/// (`ObjectKey::new` is the constructor of the one derivation, banned outside it).
#[must_use]
pub fn chosen_object_key(secret: Secret<[u8; KEY_LEN]>) -> ObjectKey {
    ObjectKey(secret)
}

/// What libsignal reads of the current state of a session record: the session
/// version and which usability flags its sender chain meets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionFlags {
    /// The session version (3 before PQXDH, 4 with it).
    pub version: u32,
    /// Whether the current state has a sender chain at all.
    pub sender_chain: bool,
    /// Whether the state was established with PQXDH.
    pub pqxdh: bool,
    /// Whether the state carries the SPQR state.
    pub spqr: bool,
}

/// The flags of the current state of `record`, for the tests that check a
/// fixture is the state it claims.
///
/// # Errors
///
/// [`KeysError::Internal`] if libsignal cannot read the state.
pub fn session_flags(record: &SignalSessionRecord) -> Result<SessionFlags, KeysError> {
    let usable = |requirements| {
        record
            .0
            .has_usable_sender_chain(SystemTime::UNIX_EPOCH, requirements)
            .map_err(internal)
    };
    Ok(SessionFlags {
        version: record.0.session_version().map_err(internal)?,
        sender_chain: usable(SessionUsabilityRequirements::empty())?,
        pqxdh: usable(SessionUsabilityRequirements::EstablishedWithPqxdh)?,
        spqr: usable(SessionUsabilityRequirements::Spqr)?,
    })
}

/// libsignal's initiator step from `bundle` on a plain store, with no floor,
/// that holds `old` for the remote address of `stores`: the new record, whose
/// current state is the new one and whose archived state is `old`'s. The
/// guarded store refuses `old`, so this is the one way a test builds a record
/// with an archived state below the floor.
///
/// # Errors
///
/// The mapped libsignal error.
pub fn start_over(
    old: &SignalSessionRecord,
    stores: &mut SessionStores<'_>,
    bundle: &SignalPreKeyBundle,
    now: SystemTime,
) -> Result<SignalSessionRecord, KeysError> {
    let mut plain = InMemSessionStore::new();
    let remote = stores.remote.as_libsignal();
    run_ready(plain.store_session(remote, &old.0))?.map_err(internal)?;
    run_ready(process_prekey_bundle(
        remote,
        stores.local.as_libsignal(),
        &mut plain,
        stores.identity.as_libsignal(),
        &bundle.0,
        now,
        &mut stores.rng,
    ))?
    .map_err(|error| map_protocol_error(&error))?;
    run_ready(plain.load_session(remote))?
        .map_err(internal)?
        .map(SignalSessionRecord)
        .ok_or(KeysError::Internal)
}

/// libsignal's decrypt of `message` on a plain store, with no floor, that
/// holds `record` for the remote address of `stores`; every other store is
/// `stores`'. The control of the floor tests: it shows that a refusal is the
/// floor and not a message the pinned libsignal cannot read.
///
/// # Errors
///
/// The mapped libsignal error.
pub fn decrypt_without_the_floor(
    message: &SignalCiphertext,
    record: &SignalSessionRecord,
    stores: &mut SessionStores<'_>,
) -> Result<Zeroizing<Vec<u8>>, KeysError> {
    let mut plain = InMemSessionStore::new();
    let remote = stores.remote.as_libsignal();
    run_ready(plain.store_session(remote, &record.0))?.map_err(internal)?;
    run_ready(message_decrypt(
        &message.0,
        remote,
        stores.local.as_libsignal(),
        &mut plain,
        stores.identity.as_libsignal(),
        stores.pre_keys.as_libsignal(),
        stores.signed_pre_keys.as_libsignal(),
        stores.kyber_pre_keys.as_libsignal(),
        &mut stores.rng,
    ))?
    .map(Zeroizing::new)
    .map_err(|error| map_protocol_error(&error))
}
