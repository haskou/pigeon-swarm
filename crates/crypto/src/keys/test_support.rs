// SPDX-License-Identifier: AGPL-3.0-only
//! Test helpers that need libsignal's key types, so no test outside `keys`
//! names them. Compiled under `cfg(test)` only.

use libsignal_protocol::{
    CiphertextMessage, GenericSignedPreKey as _, KeyPair, KyberPreKeyStore as _, PreKeyBundle,
    PreKeyStore as _, SignedPreKeyStore as _,
};

use super::bundle::SignalPreKeyBundle;
use super::curve::{CurvePublicKey, GROUP_ORDER_LE, SIGNATURE_LEN};
use super::kyber_store::{HeldKyberPreKeys, MarkCheck};
use super::message::SignalCiphertext;
use super::session_store::{SessionPreKeys, SessionSignedPreKeys};
use crate::error::IdentityKeyError;
use crate::prekeys::{KyberPrekeySecret, OneTimePrekeySecret, SignedPrekeySecret};
use crate::random::AbortingRng;
use crate::ready::run_ready;

/// The crate of libsignal's AES-256-GCM as a path names it, for the text scans
/// of tests outside the adapter.
pub(crate) const AEAD_CRATE: &str = "signal_crypto";

/// The same signature with `s + L` in place of `s` (the sign bit kept): the
/// second encoding libsignal alone accepts. `s < L < 2^253`, so the sum stays
/// below `2^253` and passes libsignal's own bound.
pub(crate) fn with_group_order_added(signature: &[u8; SIGNATURE_LEN]) -> [u8; SIGNATURE_LEN] {
    let sign_bit = signature[63] & 0b1000_0000;
    let mut out = *signature;
    out[63] &= 0b0111_1111;
    let mut carry = 0_u16;
    for (byte, order_byte) in out[32..].iter_mut().zip(GROUP_ORDER_LE) {
        let sum = u16::from(*byte) + u16::from(order_byte) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(out[63] & 0b1110_0000, 0, "s + L stays below 2^253");
    out[63] |= sign_bit;
    out
}

/// A public key of a freshly generated libsignal pair, through the parser.
pub(crate) fn real_curve_public_key() -> CurvePublicKey {
    let pair = KeyPair::generate(&mut AbortingRng);
    CurvePublicKey::from_serialized(&pair.public_key.serialize()).expect("generated key")
}

/// The serialized public key of a freshly generated ML-KEM-1024 pair.
pub(crate) fn real_kem_public_key_bytes() -> Vec<u8> {
    use libsignal_protocol::kem;
    kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut AbortingRng)
        .public_key
        .serialize()
        .to_vec()
}

/// Whether libsignal alone verifies `signature` under the serialized key
/// `key`, without the canonical-scalar check of
/// [`CurvePublicKey::verify_xeddsa`]: it shows that a malleated signature
/// really is a second encoding libsignal accepts.
pub(crate) fn libsignal_accepts(
    key: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    CurvePublicKey::from_serialized(key)
        .expect("canonical key")
        .to_libsignal_key()
        .expect("canonical key")
        .verify_signature(message, signature)
}

/// The 33-byte public key libsignal derives from the private scalar `scalar`.
pub(crate) fn libsignal_public_key_of(scalar: &[u8; 32]) -> [u8; 33] {
    let private = libsignal_protocol::PrivateKey::deserialize(scalar).expect("32 bytes");
    let public = private.public_key().expect("public key");
    <[u8; 33]>::try_from(&*public.serialize()).expect("33 bytes")
}

/// The scalar as libsignal clamps it when it reads the 32 bytes.
pub(crate) fn clamped_scalar(scalar: &[u8]) -> [u8; 32] {
    let private = libsignal_protocol::PrivateKey::deserialize(scalar).expect("32 bytes");
    <[u8; 32]>::try_from(private.serialize().as_slice()).expect("32 bytes")
}

/// What a prekey record holds, as libsignal reads it back: id, creation time
/// (`0` for a one-time prekey, whose record has none), signature (empty for a
/// one-time prekey), public and private halves.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RecordView {
    pub(crate) id: u32,
    pub(crate) created_millis: u64,
    pub(crate) signature: Vec<u8>,
    pub(crate) public: Vec<u8>,
    pub(crate) private: Vec<u8>,
}

/// The record the session's prekey store builds from `secret`.
pub(crate) fn one_time_record(secret: &OneTimePrekeySecret) -> RecordView {
    let mut store = SessionPreKeys::default();
    secret.save_to(&mut store).expect("saved");
    let record = run_ready(store.get_pre_key(secret.id().to_libsignal()))
        .expect("ready")
        .expect("held");
    let pair = record.key_pair().expect("key pair");
    RecordView {
        id: u32::from(record.id().expect("id")),
        created_millis: 0,
        signature: Vec::new(),
        public: pair.public_key.serialize().to_vec(),
        private: pair.private_key.serialize(),
    }
}

/// The record the session's signed prekey store builds from `secret`.
pub(crate) fn signed_record(secret: &SignedPrekeySecret) -> RecordView {
    let mut store = SessionSignedPreKeys::default();
    secret.save_to(&mut store).expect("saved");
    let record = run_ready(store.get_signed_pre_key(secret.id().to_libsignal()))
        .expect("ready")
        .expect("held");
    let pair = record.key_pair().expect("key pair");
    RecordView {
        id: u32::from(record.id().expect("id")),
        created_millis: record.timestamp().expect("timestamp").epoch_millis(),
        signature: record.signature().expect("signature"),
        public: pair.public_key.serialize().to_vec(),
        private: pair.private_key.serialize(),
    }
}

/// A Kyber store check that refuses every mark: the record reads below never
/// mark.
struct NoMark;

impl MarkCheck for NoMark {
    fn accept(
        &mut self,
        _signed_prekey_id: u32,
        _kyber_prekey_id: u32,
        _base_key: Result<CurvePublicKey, IdentityKeyError>,
    ) -> bool {
        false
    }
}

/// The record the Kyber store of a first-message open builds from `secret`.
pub(crate) fn kyber_record(secret: &KyberPrekeySecret) -> RecordView {
    let mut store = HeldKyberPreKeys::new(NoMark);
    secret.hold_in(&mut store).expect("held");
    let record = run_ready(store.get_kyber_pre_key(secret.id().to_libsignal()))
        .expect("ready")
        .expect("held");
    let pair = record.key_pair().expect("key pair");
    RecordView {
        id: u32::from(record.id().expect("id")),
        created_millis: record.timestamp().expect("timestamp").epoch_millis(),
        signature: record.signature().expect("signature"),
        public: pair.public_key.serialize().to_vec(),
        private: pair.secret_key.serialize().to_vec(),
    }
}

/// The serialized private scalar of a freshly generated Curve25519 pair.
pub(crate) fn real_curve_private_bytes() -> Vec<u8> {
    KeyPair::generate(&mut AbortingRng).private_key.serialize()
}

/// The serialized public key of a freshly generated Curve25519 pair.
pub(crate) fn real_curve_public_bytes() -> Vec<u8> {
    KeyPair::generate(&mut AbortingRng)
        .public_key
        .serialize()
        .to_vec()
}

/// The serialized public and secret key of a freshly generated ML-KEM-1024
/// pair.
pub(crate) fn real_kem_pair_bytes() -> (Vec<u8>, Vec<u8>) {
    use libsignal_protocol::kem;
    let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut AbortingRng);
    (
        pair.public_key.serialize().to_vec(),
        pair.secret_key.serialize().to_vec(),
    )
}

/// The serialized public and secret key of a freshly generated round-3
/// `Kyber1024` pair (type byte `0x08`), which libsignal always builds and
/// reads. The negative fixture of every KEM entry point (ADR 0012 section 4
/// card PQ-15): no product path accepts it, so this is not a legacy path.
pub(crate) fn real_kyber1024_pair_bytes() -> (Vec<u8>, Vec<u8>) {
    use libsignal_protocol::kem;
    let pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut AbortingRng);
    (
        pair.public_key.serialize().to_vec(),
        pair.secret_key.serialize().to_vec(),
    )
}

/// The base key a `PreKeySignalMessage` carries, serialized.
pub(crate) fn base_key_bytes(message: &libsignal_protocol::PreKeySignalMessage) -> Vec<u8> {
    message.base_key().serialize().to_vec()
}

/// Whether libsignal alone reads `key` (whatever its encoding) and verifies
/// `signature` under it: it shows that an aliased key really verifies.
pub(crate) fn libsignal_reads_and_verifies(
    key: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    libsignal_protocol::PublicKey::deserialize(key)
        .expect("libsignal reads it")
        .verify_signature(message, signature)
}

/// libsignal's bundle inside `bundle`, for the floor tests of the session
/// module, which start a state on a store without the gate.
pub(crate) const fn libsignal_bundle(bundle: &SignalPreKeyBundle) -> &PreKeyBundle {
    &bundle.0
}

/// `message` as the crate's ciphertext, for the floor tests of the session
/// module, which frame a message the pinned libsignal parsed.
pub(crate) const fn ciphertext_of(message: CiphertextMessage) -> SignalCiphertext {
    SignalCiphertext(message)
}
