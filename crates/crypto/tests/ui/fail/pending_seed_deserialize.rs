// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn main() {
    fn decode(text: &str) -> PendingSeed {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
