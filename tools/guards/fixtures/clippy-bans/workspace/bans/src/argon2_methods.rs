// SPDX-License-Identifier: AGPL-3.0-only
//! The five argon2 and password-hash method entries (ADR 0002 section 2.4),
//! each called once on a value of the `producer` crate, never spelling the type.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};

pub fn calls() {
    let hasher = producer::argon2_hasher();
    let params = producer::argon2_params();
    let mut output = [0_u8; 32];
    let _ = hasher.hash_password_into(b"password", &[0_u8; 16], &mut output);
    let mut blocks = producer::argon2_blocks();
    let _ = hasher.fill_memory(b"password", &[0_u8; 16], &mut blocks[..]);
    let salt = SaltString::from_b64("c2FsdHNhbHRzYWx0").unwrap();
    let phc = hasher.hash_password(b"password", &salt).unwrap();
    let _ = hasher.hash_password_customized(b"password", None, None, params, &salt);
    let phc_text = phc.to_string();
    let parsed = PasswordHash::new(&phc_text).unwrap();
    let _ = hasher.verify_password(b"password", &parsed);
}
