// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn main() {
    fn decode(text: &str) -> HedgeKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
