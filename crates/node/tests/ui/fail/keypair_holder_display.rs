// SPDX-License-Identifier: AGPL-3.0-only
//! The node-side holder of the libp2p key has no `Display` (ADR 0031 section
//! 5.5 requirement 2).
use pigeon_node::identity::NodeKeypair;

fn main() {
    fn print(holder: &NodeKeypair) -> String {
        format!("{holder}")
    }
    let _ = print;
}
