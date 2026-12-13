// SPDX-License-Identifier: AGPL-3.0-only
// A root key is drawn or opened, never made of chosen bytes; the test
// constructor `from_test_bytes` is not tried here, because the `test-support`
// feature is on in the graph of this harness (twin:
// `random_purpose_twins::a_root_key_is_drawn_or_opened`).
use pigeon_crypto_primitives::local_protection::RootKey;

fn forge() {
    let _ = RootKey::from_bytes([7; 32]);
    let _ = RootKey::new([7; 32]);
    let _ = RootKey::default();
}

fn main() {
    let _ = forge;
}
