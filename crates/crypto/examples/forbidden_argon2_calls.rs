// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the argon2 `disallowed-methods` of `clippy.toml`
//! (ADR 0002 section 2.4): every call below is forbidden outside the `kdf`
//! module, so clippy must report one `disallowed_methods` error per call (5).
//! `tests/clippy_disallowed.rs` runs it and fails if one stays quiet or if the
//! count differs. The argon2 types are named on purpose, so the test runs with
//! `-A clippy::disallowed_types`; the type entries have their own control in
//! `forbidden_argon2_types.rs`. Never part of a normal build: the example needs
//! the `lint-negative-controls` feature.
#![allow(
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    reason = "throwaway negative control, never run"
)]

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Block, Params, Version};

fn main() {
    let params = Params::new(1024, 3, 4, Some(32)).unwrap();
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
    let mut output = [0_u8; 32];
    // 1: the one-shot API allocates and frees the matrix itself, unwiped.
    let _ = hasher.hash_password_into(b"password", &[0_u8; 16], &mut output);
    let mut blocks = vec![Block::default(); 1024];
    // 2: matrix handling belongs to the kdf module.
    let _ = hasher.fill_memory(b"password", &[0_u8; 16], &mut blocks[..]);
    let salt = SaltString::from_b64("c2FsdHNhbHRzYWx0").unwrap();
    // 3: the PHC-string API allocates the matrix itself.
    let phc = hasher.hash_password(b"password", &salt).unwrap();
    // 4: same, with explicit parameters.
    let _ = hasher.hash_password_customized(b"password", None, None, params, &salt);
    let phc_text = phc.to_string();
    let parsed = PasswordHash::new(&phc_text).unwrap();
    // 5: a blanket impl over `PasswordHasher`.
    let _ = hasher.verify_password(b"password", &parsed);
}
