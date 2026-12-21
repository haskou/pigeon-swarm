// SPDX-License-Identifier: AGPL-3.0-only
//! The node-side holder of the libp2p key has no `Clone` (ADR 0031 section
//! 5.5 requirement 2): the one copy it hands out goes to the swarm builder.
use pigeon_node::identity::NodeKeypair;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<NodeKeypair>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&NodeKeypair` would silently clone the reference, hence the owned receiver).
    fn duplicate(holder: NodeKeypair) {
        let _ = holder.clone();
    }
    let _ = duplicate;
}
