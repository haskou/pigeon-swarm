// SPDX-License-Identifier: AGPL-3.0-only
// A private instance takes the proto network id (1 to 255 bytes), never raw
// bytes, so `n` is 0 exactly for the public instance (ADR 0031 section 5.2;
// twin: `node_keys_twins::a_private_instance_takes_a_network_id`).
use pigeon_crypto::node_keys::NodeInstance;

fn raw(bytes: Vec<u8>, slice: &[u8]) {
    let _ = NodeInstance::Private(bytes);
    let _ = NodeInstance::Private(slice);
}

fn main() {
    let _ = raw;
}
