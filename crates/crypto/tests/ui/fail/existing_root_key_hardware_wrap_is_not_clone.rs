// SPDX-License-Identifier: AGPL-3.0-only
// The token of a checked move onto a hardware key is not `Clone`: one move
// reaches one write of the key files.
use pigeon_crypto::local_protection::factor_modes::hardware_key::ExistingRootKeyHardwareWrap;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ExistingRootKeyHardwareWrap>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(token: ExistingRootKeyHardwareWrap) {
        let _ = token.clone();
    }
    let _ = duplicate;
}
