// SPDX-License-Identifier: AGPL-3.0-only
//! Keys inside a libsignal `PreKeySignalMessage`, read through the canonical
//! parser (PS-785).

use libsignal_protocol::PreKeySignalMessage;

use super::CurvePublicKey;
use crate::error::IdentityKeyError;
use crate::identity::IdentityPublicKey;

/// The sender's identity key named by `message`, validated.
///
/// # Errors
///
/// [`IdentityKeyError`] if the key is not canonical.
pub(crate) fn identity_key(
    message: &PreKeySignalMessage,
) -> Result<IdentityPublicKey, IdentityKeyError> {
    CurvePublicKey::from_libsignal_key(message.identity_key().public_key())
        .map(IdentityPublicKey::from_curve_key)
}

/// The base key of `message`, validated (ADR 0001 section 2.9 \[A2\]).
///
/// # Errors
///
/// [`IdentityKeyError`] if the key is not canonical.
pub(crate) fn base_key(message: &PreKeySignalMessage) -> Result<CurvePublicKey, IdentityKeyError> {
    CurvePublicKey::from_libsignal_key(message.base_key())
}
