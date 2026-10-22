// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::password::Password;

fn main() {
    fn encode(secret: &Password) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
