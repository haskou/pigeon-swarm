// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the AEAD, cipher, MAC and KDF `disallowed-types` of `clippy.toml`
//! (card PS-863): each line names one entry point that takes a chosen key, by its full
//! path, so clippy must report exactly one `disallowed_types` error per line (14).
//! `tests/clippy_disallowed.rs` runs it and fails on any other count. Never part of
//! a normal build (it needs the `lint-negative-controls` feature) and never run.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

// A generic function, so the two lines that name `GenericHkdf` name no HMAC type as well.
fn generic_hkdf<H: hkdf::HmacImpl>(key: &[u8], _witness: Option<H>) {
    let _ = hkdf::GenericHkdf::<H>::new(None, key);
    let _ = hkdf::GenericHkdfExtract::<H>::new(None);
}

fn main() {
    let key = [0_u8; 32];
    let nonce = [0_u8; 12];
    let _ = signal_crypto::Aes256GcmEncryption::new(&key, &nonce, b"");
    let _ = signal_crypto::Aes256GcmDecryption::new(&key, &nonce, b"");
    let _ = hkdf::Hkdf::<sha2::Sha256>::new(None, &key);
    let _ = hkdf::HkdfExtract::<sha2::Sha256>::new(None);
    let _ = hkdf::SimpleHkdf::<sha2::Sha256>::new(None, &key);
    let _ = hkdf::SimpleHkdfExtract::<sha2::Sha256>::new(None);
    let _ = signal_crypto::Aes256Ctr32::from_key(&key, &nonce, 0);
    let _ = signal_crypto::CryptographicMac::new("HmacSha256", &key);
    let witness: Option<hmac::Hmac<sha2::Sha256>> = None;
    generic_hkdf(&key, witness);
    let _: Option<hmac::HmacReset<sha2::Sha256>> = None;
    let _: Option<hmac::SimpleHmac<sha2::Sha256>> = None;
    let _: Option<hmac::SimpleHmacReset<sha2::Sha256>> = None;
}
