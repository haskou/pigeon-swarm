// SPDX-License-Identifier: AGPL-3.0-only
// The operator key has no byte exit and hands out no AES key (ADR 0031
// section 5.1 rule 5; twin:
// `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::OperatorKey;

fn read(key: &OperatorKey) {
    let _ = key.expose();
    let _ = key.as_bytes();
    let _ = key.to_bytes();
    let _ = key.aead_key();
}

fn main() {
    let _ = read;
}
