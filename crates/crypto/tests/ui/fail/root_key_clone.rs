// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::RootKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<RootKey>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&RootKey` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: RootKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
