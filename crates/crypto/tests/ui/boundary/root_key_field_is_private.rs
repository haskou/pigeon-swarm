// SPDX-License-Identifier: AGPL-3.0-only
// The block of a root key is private to its module (twin:
// `random_purpose_twins::a_root_key_is_opened_sealed_and_hedged_in_place`).
use pigeon_crypto_primitives::local_protection::RootKey;

fn peek(root_key: &RootKey) {
    let _ = &root_key.0;
}

fn main() {
    let _ = peek;
}
