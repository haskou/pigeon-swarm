// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::factor::Factor;

fn main() {
    fn decode(text: &str) -> Factor {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
