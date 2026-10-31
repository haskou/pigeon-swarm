// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::RawOutput;

fn main() {
    fn decode(text: &str) -> RawOutput {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
