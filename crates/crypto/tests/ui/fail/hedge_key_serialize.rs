// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn main() {
    fn encode(secret: &HedgeKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
