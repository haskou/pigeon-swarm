// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ReceivedWriteGrant>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(secret: ReceivedWriteGrant) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
