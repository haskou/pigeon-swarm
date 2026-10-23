// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::RootKey;

fn main() {
    fn encode(secret: &RootKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
