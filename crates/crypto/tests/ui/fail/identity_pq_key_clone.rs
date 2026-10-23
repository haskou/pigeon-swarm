// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<IdentityPqKey>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&IdentityPqKey` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: IdentityPqKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
