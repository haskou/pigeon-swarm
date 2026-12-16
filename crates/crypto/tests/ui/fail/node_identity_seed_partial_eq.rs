// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NodeIdentitySeed;

fn main() {
    fn same(a: &NodeIdentitySeed, b: &NodeIdentitySeed) -> bool {
        a == b
    }
    let _ = same;
}
