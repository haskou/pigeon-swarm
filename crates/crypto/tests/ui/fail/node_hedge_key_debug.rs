// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NodeHedgeKey;

fn main() {
    fn print(secret: &NodeHedgeKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
