// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter module of the subset fixture.
#![cfg_attr(
    not(pigeon_keys_audit),
    allow(
        clippy::disallowed_types,
        clippy::disallowed_methods,
        reason = "the fixture adapter names key types on purpose"
    )
)]

use libsignal_core::curve::PublicKey;

pub fn leak_public() -> PublicKey {
    PublicKey([5_u8; 33])
}

/// The key type itself under the feature `test-support`.
#[cfg(feature = "test-support")]
pub fn exposed() -> PublicKey {
    PublicKey([7_u8; 33])
}

/// A plain value of the same shape without the feature `test-support`.
#[cfg(not(feature = "test-support"))]
pub fn exposed() -> Plain {
    Plain([7_u8; 33])
}

/// The plain stand-in of the key type.
#[cfg(not(feature = "test-support"))]
pub struct Plain(pub [u8; 33]);
