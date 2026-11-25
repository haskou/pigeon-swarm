// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::record_tag::RecordKeys;

fn main() {
    fn decode(text: &str) -> RecordKeys {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
