// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::RawOutput;

fn main() {
    fn encode(secret: &RawOutput) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
