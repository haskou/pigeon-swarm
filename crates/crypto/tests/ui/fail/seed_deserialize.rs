// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

fn main() {
    fn decode(text: &str) -> Seed {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
