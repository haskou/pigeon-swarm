// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NetworkKey;

fn main() {
    fn same(a: &NetworkKey, b: &NetworkKey) -> bool {
        a == b
    }
    let _ = same;
}
