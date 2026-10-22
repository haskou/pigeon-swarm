// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::password::Password;

fn main() {
    fn decode(text: &str) -> Password {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
