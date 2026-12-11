// SPDX-License-Identifier: AGPL-3.0-only
// The AES-256-GCM of `signal-crypto` with a raw key: only the key adapter
// may call it, through its purpose-typed wrapper.
fn seal(key: &[u8; 32], nonce: &[u8; 12]) -> bool {
    signal_crypto::Aes256GcmEncryption::new(key, nonce, b"").is_ok()
}

fn main() {
    let _ = seal(&[0; 32], &[0; 12]);
}
