// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::WriteGrant;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<WriteGrant>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(secret: WriteGrant) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
