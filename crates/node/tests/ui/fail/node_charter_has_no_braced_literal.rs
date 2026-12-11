// SPDX-License-Identifier: AGPL-3.0-only
//! The private field of the node charter cannot be named in a braced literal either (E0451).

fn main() {
    let _ = pigeon_node_charter::NodeCharter { 0: () };
}
