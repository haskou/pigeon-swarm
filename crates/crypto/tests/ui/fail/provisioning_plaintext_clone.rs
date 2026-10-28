// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ProvisioningPlaintext>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&ProvisioningPlaintext` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: ProvisioningPlaintext) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
