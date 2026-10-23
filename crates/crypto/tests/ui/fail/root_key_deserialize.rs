// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::RootKey;

fn main() {
    fn decode(text: &str) -> RootKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
