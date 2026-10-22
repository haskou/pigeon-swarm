// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    fn same(a: &DeviceAuthKey, b: &DeviceAuthKey) -> bool {
        a == b
    }
    let _ = same;
}
