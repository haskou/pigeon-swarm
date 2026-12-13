// SPDX-License-Identifier: AGPL-3.0-only
// The node secret has no byte exit (ADR 0031 section 5.5; twin:
// `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::NodeSecret;

fn read(secret: &NodeSecret) {
    let _ = secret.expose();
    let _ = secret.as_bytes();
    let _ = secret.to_bytes();
}

fn main() {
    let _ = read;
}
