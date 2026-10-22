// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::password::Password;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<Password>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&Password` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: Password) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
