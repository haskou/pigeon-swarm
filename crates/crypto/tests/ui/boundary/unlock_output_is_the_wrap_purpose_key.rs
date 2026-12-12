// SPDX-License-Identifier: AGPL-3.0-only
// The wrap key is the key adapter's `WrapKey`: the object-key functions refuse it
// (twin: `password_chain_purpose_twins::the_wrap_key_has_one_function_per_mode`).
use pigeon_crypto_primitives::password::PwKey;
use pigeon_crypto_primitives::unlock;

fn seal(pw: &PwKey) {
    let wrap_key = unlock::password_only(pw).unwrap();
    let mut body = [0_u8; 4];
    let _ = pigeon_keys::aead::seal_object(&wrap_key, &[0_u8; 12], b"", &mut body);
}

fn main() {
    let _ = seal;
}
