// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn main() {
    fn decode(text: &str) -> ReceivedWriteGrant {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
