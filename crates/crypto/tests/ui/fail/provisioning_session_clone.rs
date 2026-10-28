// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::initiator::ProvisioningSession;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ProvisioningSession>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&ProvisioningSession` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: ProvisioningSession) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
