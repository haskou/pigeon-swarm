// SPDX-License-Identifier: AGPL-3.0-only
//! The node charter is not `Clone` (E0277): no value is copied out of a borrowed one, and no
//! constructor trait can be reached by inference from a crate without the edge.
use pigeon_node_charter::NodeCharter;

fn copied(charter: &NodeCharter) -> NodeCharter {
    <NodeCharter as Clone>::clone(charter)
}

fn main() {
    let _ = copied;
}
