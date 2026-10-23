// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::database_key::DatabaseKey;

fn main() {
    fn encode(secret: &DatabaseKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
