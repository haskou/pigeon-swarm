// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter module of the shipped-branch fixture.
#![cfg_attr(
    not(pigeon_keys_audit),
    allow(
        clippy::disallowed_types,
        clippy::disallowed_methods,
        reason = "the fixture adapter names key types on purpose"
    )
)]

use libsignal_core::curve::PublicKey;

/// The length of a serialized public key.
pub const KEY_LENGTH: usize = 33;

pub fn accepts(key: &PublicKey) -> bool {
    key.serialize().len() == KEY_LENGTH
}
