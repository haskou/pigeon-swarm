// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NodeIdentitySeed;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<NodeIdentitySeed>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&NodeIdentitySeed` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: NodeIdentitySeed) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
