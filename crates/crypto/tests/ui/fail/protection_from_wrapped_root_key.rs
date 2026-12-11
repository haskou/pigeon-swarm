// SPDX-License-Identifier: AGPL-3.0-only
// A stored wrap gives a `Protection` only through an unlock whose tag verified;
// there is no conversion from the wrap itself.
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::protection::Protection;

fn forge(wrapped: WrappedRootKey) {
    let _ = Protection::from(wrapped.clone());
    let _: Protection = wrapped.into();
}

fn main() {
    let _ = forge;
}
