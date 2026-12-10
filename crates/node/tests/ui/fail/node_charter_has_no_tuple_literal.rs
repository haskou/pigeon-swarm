// SPDX-License-Identifier: AGPL-3.0-only
//! The node charter has a private field: even the node, which depends on its crate, gets one only
//! from `NodeCharter::mint`, never from a tuple literal: its tuple constructor is private (E0603).

fn main() {
    let _ = pigeon_node_charter::NodeCharter(());
}
