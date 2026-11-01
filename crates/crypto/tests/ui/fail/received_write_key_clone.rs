// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ReceivedWriteKey>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(secret: ReceivedWriteKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
