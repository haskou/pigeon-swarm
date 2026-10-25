// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<TemporaryIdentity>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&TemporaryIdentity` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: TemporaryIdentity) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
