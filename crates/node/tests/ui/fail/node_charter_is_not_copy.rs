// SPDX-License-Identifier: AGPL-3.0-only
//! The node charter is not `Copy`: a minted value moves (E0382).
use pigeon_node_charter::NodeCharter;

fn main() {
    let charter = NodeCharter::mint();
    let moved = charter;
    let again = charter;
    let _ = (moved, again);
}
