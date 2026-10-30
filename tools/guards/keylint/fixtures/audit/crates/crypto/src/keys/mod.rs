// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter module of the audit fixture.
#![cfg_attr(
    not(pigeon_keys_audit),
    allow(
        clippy::disallowed_types,
        clippy::disallowed_methods,
        reason = "the fixture adapter uses the tagged row on purpose"
    )
)]

pub mod uses;

pub fn key_length() -> usize {
    uses::tagged_row_use()
}
