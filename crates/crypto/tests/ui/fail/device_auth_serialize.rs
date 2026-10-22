// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    fn encode(secret: &DeviceAuthKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
