// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn encode(secret: &ReceivedWriteKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
