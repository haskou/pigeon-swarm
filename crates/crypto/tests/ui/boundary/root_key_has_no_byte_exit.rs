// SPDX-License-Identifier: AGPL-3.0-only
// A root key has no byte exit; the test reader `test_bytes` is not tried here,
// because the `test-support` feature is on in the graph of this harness (twin:
// `random_purpose_twins::a_root_key_is_opened_sealed_and_hedged_in_place`).
use pigeon_crypto_primitives::local_protection::RootKey;

fn read(root_key: &RootKey) {
    let _ = root_key.expose();
    let _ = root_key.as_bytes();
    let _ = root_key.read();
    let _ = root_key.bytes();
}

fn main() {
    let _ = read;
}
