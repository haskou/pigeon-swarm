// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn main() {
    fn encode(secret: &PendingSeed) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
