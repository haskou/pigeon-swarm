// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the cipher `disallowed-methods` of `clippy.toml` (card PS-863):
//! calls both AES-CBC functions with a chosen key, so clippy must report exactly one
//! `disallowed_methods` error per call (2). `tests/clippy_disallowed.rs` runs it and fails
//! on any other count. Never part of a normal build (it needs the `lint-negative-controls`
//! feature) and never run.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

fn main() {
    let key = [0_u8; 32];
    let iv = [0_u8; 16];
    let _ = signal_crypto::aes_256_cbc_encrypt(b"", &key, &iv);
    let _ = signal_crypto::aes_256_cbc_decrypt(b"", &key, &iv);
}
