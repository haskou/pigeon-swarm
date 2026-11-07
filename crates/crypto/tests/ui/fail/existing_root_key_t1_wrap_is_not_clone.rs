// SPDX-License-Identifier: AGPL-3.0-only
// PS-973 (holder SL-HOLD-PS973 4/7 H7): the token of a checked T1 re-wrap is not `Clone`:
// one re-wrap reaches one write of the T1 files, with its one attempt.
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<ExistingRootKeyT1Wrap<'static>>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(token: ExistingRootKeyT1Wrap<'_>) {
        let _ = token.clone();
    }
    let _ = duplicate;
}
