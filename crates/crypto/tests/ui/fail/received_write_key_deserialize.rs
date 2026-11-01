// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn decode(text: &str) -> ReceivedWriteKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
