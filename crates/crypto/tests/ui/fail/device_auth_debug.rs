// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    fn print(secret: &DeviceAuthKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
