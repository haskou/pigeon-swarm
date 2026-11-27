// SPDX-License-Identifier: AGPL-3.0-only
//! The node crate of the release-alone fixture: it uses the adapter crate without the feature `cli-surface`.

/// The length of a serialized public key.
pub fn key_length() -> usize {
    pigeon_crypto::key_length()
}
