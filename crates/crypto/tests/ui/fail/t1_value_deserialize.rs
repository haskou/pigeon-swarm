// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn main() {
    fn decode(text: &str) -> T1Value {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
