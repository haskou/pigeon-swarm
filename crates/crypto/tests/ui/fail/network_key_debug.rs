// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NetworkKey;

fn main() {
    fn print(secret: &NetworkKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
