// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<HedgeKey>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&HedgeKey` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: HedgeKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
