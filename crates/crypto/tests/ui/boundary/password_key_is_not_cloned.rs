// SPDX-License-Identifier: AGPL-3.0-only
// A password key is not copied (twin:
// `password_chain_purpose_twins::the_password_key_becomes_a_wrap_key`).
use pigeon_crypto_primitives::password::PwKey;

fn copy(key: PwKey) -> PwKey {
    key.clone()
}

fn main() {
    let _ = copy;
}
