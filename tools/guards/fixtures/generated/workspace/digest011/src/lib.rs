// SPDX-License-Identifier: AGPL-3.0-only
extern crate hkdf as _;
extern crate hmac as _;

/// Planted uses: each fires the generated `digest` 0.11.3 entry of the same name.
pub fn planted() -> Vec<u8> {
    use digest::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"x");
    hasher.finalize().to_vec()
}
