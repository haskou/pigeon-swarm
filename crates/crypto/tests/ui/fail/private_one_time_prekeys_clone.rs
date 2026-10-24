// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::prekeys::PrivateOneTimePrekeys;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<PrivateOneTimePrekeys>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&PrivateOneTimePrekeys` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: PrivateOneTimePrekeys) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
