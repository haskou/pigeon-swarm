// SPDX-License-Identifier: AGPL-3.0-only
//! A banned method in a build script: clippy must report it exactly once, in
//! the unit `custom-build:build-script-build`.
#![allow(unused, reason = "throwaway fixture")]

use randomness_versions as _;

fn main() {
    let hasher = producer::argon2_hasher();
    let mut output = [0_u8; 32];
    let _ = hasher.hash_password_into(b"password", &[0_u8; 16], &mut output);
}
