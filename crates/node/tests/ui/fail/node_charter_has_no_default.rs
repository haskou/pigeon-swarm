// SPDX-License-Identifier: AGPL-3.0-only
//! The node charter has no `Default` (E0277), the constructor trait that a generic function could
//! reach by inference from the signature of the draw.
use pigeon_node_charter::NodeCharter;

fn main() {
    let _: NodeCharter = Default::default();
}
