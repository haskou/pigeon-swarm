// SPDX-License-Identifier: AGPL-3.0-only
//! Canonical form of a curve public key (ADR 0001 section 2.9).
//!
//! libsignal's `PublicKey::deserialize` accepts trailing bytes, ignores bit 255
//! and does not require `u < p`, so one curve point has several encodings that
//! verify the same signatures but hash to different identifiers. Every public
//! key that comes from outside is therefore validated here before anything
//! else is done with it, and non-canonical encodings are rejected, never
//! normalized (a rejected value cannot be signed or stored under two names).

use libsignal_protocol::PublicKey;

use crate::error::IdentityKeyError;

/// Serialized length of a curve public key: type byte plus 32-byte X25519 `u`.
pub(crate) const PUBLIC_KEY_LEN: usize = 33;

/// The libsignal type byte of a Curve25519 key.
const CURVE_KEY_TYPE: u8 = 0x05;

/// Validated, serialized public key bytes. Only [`validate_public_key`] and
/// [`from_libsignal`] build one.
pub(crate) type PublicKeyBytes = [u8; PUBLIC_KEY_LEN];

/// Length of an `XEdDSA` signature: `R` (32 bytes) then `s` (32 bytes, the
/// top bit of its last byte carrying the sign of the Edwards key).
pub(crate) const SIGNATURE_LEN: usize = 64;

/// The order `L` of the Ed25519 prime-order group, `2^252 +
/// 27742317777372353535851937790883648493` (RFC 8032 section 5.1),
/// little-endian.
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Whether the scalar `s` of an `XEdDSA` signature is canonical, `s < L`.
///
/// libsignal (`b2a5c30`, `rust/core/src/curve/curve25519.rs`,
/// `verify_signature`) refuses only `s >= 2^253` and then reduces `s` modulo
/// `L`, so `s` and `s + L` both verify: one signature would have two
/// encodings (security-lead finding on PS-020; the handbook rule on canonical
/// form). Every Pigeon verifier of an `XEdDSA` signature checks this first.
/// A range check on public bytes, not a primitive.
pub(crate) fn signature_scalar_is_canonical(signature: &[u8; SIGNATURE_LEN]) -> bool {
    let mut scalar = [0_u8; 32];
    scalar.copy_from_slice(&signature[32..]);
    scalar[31] &= 0b0111_1111; // the sign bit is not part of `s`
    // Compare as little-endian numbers, most significant byte first.
    for (byte, order_byte) in scalar.iter().rev().zip(GROUP_ORDER_LE.iter().rev()) {
        if byte != order_byte {
            return byte < order_byte;
        }
    }
    false // s == L
}

/// Verifies an `XEdDSA` signature of a validated public key: the scalar check
/// `s < L` first, then libsignal. The one place the mailbox keys verify.
pub(crate) fn verify_xeddsa(
    key: &PublicKeyBytes,
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    signature_scalar_is_canonical(signature) && {
        #[cfg(feature = "test-support")]
        crate::work_count::record_classical_signature_check();
        to_libsignal(key).is_ok_and(|key| key.verify_signature(message, signature))
    }
}

/// Checks `input` in the order of ADR 0001 section 2.9 and returns the exact
/// bytes on success.
///
/// 1. exactly 33 bytes;
/// 2. first byte `0x05` (checked here, so a key type added to libsignal later
///    is not accepted without an ADR change);
/// 3. libsignal can read it;
/// 4. `PublicKey::is_canonical` (bit 255 clear, `u < p`, prime-order subgroup);
/// 5. re-serialization gives back the input.
///
/// # Errors
///
/// The first failing check as an [`IdentityKeyError`]; it carries no key bytes.
pub(crate) fn validate_public_key(input: &[u8]) -> Result<PublicKeyBytes, IdentityKeyError> {
    let bytes = PublicKeyBytes::try_from(input).map_err(|_| IdentityKeyError::BadLength)?;
    if bytes[0] != CURVE_KEY_TYPE {
        return Err(IdentityKeyError::BadType);
    }
    #[cfg(feature = "test-support")]
    crate::work_count::record_canonical_key_check();
    let key = PublicKey::deserialize(&bytes).map_err(|_| IdentityKeyError::NotACurvePoint)?;
    if !key.is_canonical() {
        return Err(IdentityKeyError::NotCanonical);
    }
    if key.serialize().as_ref() != bytes.as_slice() {
        return Err(IdentityKeyError::NotCanonical);
    }
    Ok(bytes)
}

/// Validates a public key that libsignal hands over (a remote identity key in a
/// store callback, ADR 0001 section 2.9 point 4) by serializing it and running
/// the same check as bytes from the network.
pub(crate) fn from_libsignal(key: &PublicKey) -> Result<PublicKeyBytes, IdentityKeyError> {
    validate_public_key(&key.serialize())
}

/// Reads validated bytes back as a libsignal key.
///
/// # Errors
///
/// [`IdentityKeyError::NotACurvePoint`] if libsignal refuses the bytes, which
/// cannot happen for bytes produced by [`validate_public_key`].
pub(crate) fn to_libsignal(bytes: &PublicKeyBytes) -> Result<PublicKey, IdentityKeyError> {
    PublicKey::deserialize(bytes).map_err(|_| IdentityKeyError::NotACurvePoint)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The same signature with `s + L` in place of `s` (the sign bit kept):
    /// the second encoding libsignal alone accepts. `s < L < 2^253`, so the
    /// sum stays below `2^253` and passes libsignal's own bound.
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

    fn signature_with_scalar(scalar: [u8; 32]) -> [u8; SIGNATURE_LEN] {
        let mut signature = [0x11_u8; SIGNATURE_LEN];
        signature[32..].copy_from_slice(&scalar);
        signature
    }

    #[test]
    fn a_scalar_below_the_group_order_is_canonical_and_l_or_above_is_not() {
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        let mut above = GROUP_ORDER_LE;
        above[0] += 1;
        assert!(signature_scalar_is_canonical(&signature_with_scalar(below)));
        assert!(signature_scalar_is_canonical(&signature_with_scalar(
            [0; 32]
        )));
        assert!(!signature_scalar_is_canonical(&signature_with_scalar(
            GROUP_ORDER_LE
        )));
        assert!(!signature_scalar_is_canonical(&signature_with_scalar(
            above
        )));
        let mut top = [0_u8; 32];
        top[31] = 0x1f;
        assert!(!signature_scalar_is_canonical(&signature_with_scalar(top)));
    }

    #[test]
    fn the_sign_bit_is_not_part_of_the_scalar() {
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        below[31] |= 0b1000_0000;
        assert!(signature_scalar_is_canonical(&signature_with_scalar(below)));
    }

    #[test]
    fn adding_the_group_order_makes_a_canonical_scalar_non_canonical() {
        let signature = signature_with_scalar([0x01; 32].map(|byte| byte & 0x0f));
        assert!(signature_scalar_is_canonical(&signature));
        assert!(!signature_scalar_is_canonical(&with_group_order_added(
            &signature
        )));
    }
}
