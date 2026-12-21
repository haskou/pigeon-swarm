// SPDX-License-Identifier: AGPL-3.0-only
//! The node-side holder of the libp2p key has no `Serialize` (ADR 0031 section
//! 5.5 requirement 2), so it never reaches a file or the wire.
use pigeon_node::identity::NodeKeypair;

fn main() {
    fn encode(holder: &NodeKeypair) -> String {
        serde_json::to_string(holder).unwrap()
    }
    let _ = encode;
}
