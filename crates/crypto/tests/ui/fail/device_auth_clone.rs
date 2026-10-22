// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device_auth::DeviceAuthKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<DeviceAuthKey>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&DeviceAuthKey` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: DeviceAuthKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
