// SPDX-License-Identifier: AGPL-3.0-only
// The block of a password key is a private field (twin:
// `password_chain_purpose_twins::the_password_key_becomes_a_wrap_key`).
use pigeon_crypto_primitives::password::PwKey;

fn read(key: &PwKey) {
    let _ = &key.0;
}

fn main() {
    let _ = read;
}
