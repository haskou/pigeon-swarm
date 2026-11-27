// SPDX-License-Identifier: AGPL-3.0-only
//! The cli crate of the release-alone fixture: it turns the feature `cli-surface` of the adapter crate on.

/// The length of a serialized public key.
pub fn key_length() -> usize {
    pigeon_crypto::key_length()
}
