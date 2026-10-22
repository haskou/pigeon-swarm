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
