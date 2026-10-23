// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<PendingSeed>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&PendingSeed` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: PendingSeed) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
