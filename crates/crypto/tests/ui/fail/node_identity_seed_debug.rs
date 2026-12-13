// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NodeIdentitySeed;

fn main() {
    fn print(secret: &NodeIdentitySeed) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
