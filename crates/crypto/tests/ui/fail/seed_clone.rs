// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<Seed>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&Seed` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: Seed) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
