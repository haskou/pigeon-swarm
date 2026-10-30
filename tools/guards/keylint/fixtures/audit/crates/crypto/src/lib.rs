// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter crate of the audit fixture.

pub mod keys;

/// The only thing that leaves the adapter.
pub fn key_length() -> usize {
    keys::key_length()
}
