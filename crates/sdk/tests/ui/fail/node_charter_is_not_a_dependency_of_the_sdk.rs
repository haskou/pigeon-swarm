// SPDX-License-Identifier: AGPL-3.0-only
//! The node charter is held by a crate edge (ADR 0004 section 3, ADR 0013 row 12): only
//! `pigeon-crypto` and `pigeon-node` depend on `pigeon-node-charter`, so its path does not
//! resolve in the SDK (E0433).

fn main() {
    let _ = pigeon_node_charter::NodeCharter::mint();
}
