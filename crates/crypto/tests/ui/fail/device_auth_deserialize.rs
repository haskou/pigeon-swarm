// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    fn decode(text: &str) -> DeviceAuthKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
