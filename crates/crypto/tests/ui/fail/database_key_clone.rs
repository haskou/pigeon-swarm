// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::database_key::DatabaseKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<DatabaseKey>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&DatabaseKey` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: DatabaseKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
