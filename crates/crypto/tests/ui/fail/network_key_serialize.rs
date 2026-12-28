// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NetworkKey;

fn main() {
    fn encode(secret: &NetworkKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
