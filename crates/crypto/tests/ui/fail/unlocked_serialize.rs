// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::Unlocked;

fn main() {
    fn encode(secret: &Unlocked) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
