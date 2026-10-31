// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::factor::Factor;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<Factor>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&Factor` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: Factor) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
