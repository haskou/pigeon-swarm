// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter module of the dependents fixture.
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
