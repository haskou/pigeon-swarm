// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::record_tag::RecordKeys;

fn main() {
    fn encode(secret: &RecordKeys) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
