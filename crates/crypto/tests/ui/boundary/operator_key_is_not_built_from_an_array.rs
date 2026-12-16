// SPDX-License-Identifier: AGPL-3.0-only
// The operator key is built only from the platform reader block (ADR 0031
// section 5.1 rules 4 and 5); the array constructor of the primitive layer is
// not reachable through this crate (twin:
// `node_keys_twins::an_operator_key_comes_from_a_file_block_or_the_draw`).
use pigeon_crypto::node_keys::OperatorKey;

fn forge() {
    let _ = OperatorKey::from_bytes([7; 32]);
    let _ = OperatorKey::new([7; 32]);
    let _ = OperatorKey::from_file_bytes(&[7; 32]);
    let _ = OperatorKey::generate();
}

fn main() {
    let _ = forge;
}
