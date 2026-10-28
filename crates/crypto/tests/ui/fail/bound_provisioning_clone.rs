// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::responder::BoundProvisioning;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<BoundProvisioning>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&BoundProvisioning` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: BoundProvisioning) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
