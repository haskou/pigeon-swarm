// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

fn main() {
    fn encode(secret: &Seed) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
