// SPDX-License-Identifier: AGPL-3.0-only
// A password key has no byte exit: it is only read by `unlock` (twin:
// `password_chain_purpose_twins::the_password_key_becomes_a_wrap_key`).
use pigeon_crypto_primitives::password::PwKey;

fn read(key: &PwKey) {
    let _ = key.expose();
    let _ = key.as_bytes();
    let _ = key.into_secret();
    let _ = key.read();
}

fn main() {
    let _ = read;
}
