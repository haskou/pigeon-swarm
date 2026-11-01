// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter crate of the clean fixture: its public API names no libsignal key type.

mod gate_copy;
mod keys;
pub mod kdf;

/// A number derived from a key, the only thing that leaves the adapter.
///
/// ```
/// assert_eq!(pigeon_crypto::fingerprint(), 33);
/// ```
pub fn fingerprint() -> usize {
    keys::fingerprint_of_a_fresh_key()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_fingerprint_is_the_key_length() {
        assert_eq!(super::fingerprint(), 33);
    }
}
