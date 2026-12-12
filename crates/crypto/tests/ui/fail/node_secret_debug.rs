// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NodeSecret;

fn main() {
    fn print(secret: &NodeSecret) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
