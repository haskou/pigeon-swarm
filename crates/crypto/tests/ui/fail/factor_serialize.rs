// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::factor::Factor;

fn main() {
    fn encode(secret: &Factor) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
