// SPDX-License-Identifier: AGPL-3.0-only
extern crate digest as _;

/// Planted uses: each fires the generated `digest` 0.10.7 entry of the same name.
pub fn planted() -> Vec<u8> {
    use digest::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"x");
    hasher.finalize().to_vec()
}
