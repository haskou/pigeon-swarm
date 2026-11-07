// SPDX-License-Identifier: AGPL-3.0-only
//! J1: an unpinned suppression and a key type outside the adapter.

#[allow(clippy::disallowed_methods)]
pub fn quiet() {}

/// A libsignal key type held outside the adapter: the key rule refuses it in every mode that runs it.
pub fn key_length() -> usize {
    let key = libsignal_core::curve::PublicKey([0; 33]); //~ KEY
    key.0.len() //~ KEY
}
