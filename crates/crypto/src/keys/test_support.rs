// SPDX-License-Identifier: AGPL-3.0-only
//! Test helpers that need libsignal's key types, so no test outside `keys`
//! names them (PS-785 A2). Compiled under `cfg(test)` only.

use libsignal_protocol::KeyPair;

use super::curve::{CurvePublicKey, GROUP_ORDER_LE, SIGNATURE_LEN};
use crate::random::AbortingRng;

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

/// The public and private halves a one-time prekey record holds.
pub(crate) fn one_time_record_halves(
    record: &libsignal_protocol::PreKeyRecord,
) -> ([u8; 33], [u8; 32]) {
    let pair = record.key_pair().expect("key pair");
    (
        <[u8; 33]>::try_from(&*pair.public_key.serialize()).expect("33 bytes"),
        <[u8; 32]>::try_from(pair.private_key.serialize().as_slice()).expect("32 bytes"),
    )
}

/// The public and private halves a signed prekey record holds.
pub(crate) fn signed_record_halves(
    record: &libsignal_protocol::SignedPreKeyRecord,
) -> ([u8; 33], [u8; 32]) {
    use libsignal_protocol::GenericSignedPreKey as _;
    let pair = record.key_pair().expect("key pair");
    (
        <[u8; 33]>::try_from(&*pair.public_key.serialize()).expect("33 bytes"),
        <[u8; 32]>::try_from(pair.private_key.serialize().as_slice()).expect("32 bytes"),
    )
}

/// The public and secret halves a Kyber prekey record holds, serialized.
pub(crate) fn kyber_record_halves(
    record: &libsignal_protocol::KyberPreKeyRecord,
) -> (Vec<u8>, Vec<u8>) {
    use libsignal_protocol::GenericSignedPreKey as _;
    let pair = record.key_pair().expect("key pair");
    (
        pair.public_key.serialize().to_vec(),
        pair.secret_key.serialize().to_vec(),
    )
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
