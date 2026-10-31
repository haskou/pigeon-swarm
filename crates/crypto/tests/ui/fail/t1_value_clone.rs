// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<T1Value>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&T1Value` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: T1Value) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
