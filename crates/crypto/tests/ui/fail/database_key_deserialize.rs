// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::database_key::DatabaseKey;

fn main() {
    fn decode(text: &str) -> DatabaseKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
