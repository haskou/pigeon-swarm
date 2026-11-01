// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn main() {
    fn encode(secret: &ReceivedWriteGrant) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
