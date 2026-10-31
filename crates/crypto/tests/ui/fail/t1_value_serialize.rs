// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn main() {
    fn encode(secret: &T1Value) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
