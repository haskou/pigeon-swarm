// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};

fn forge(wrapped: WrappedRootKey) {
    // A token names a wrap only after that wrap opened in this process
    // (PS-841): there is no conversion from a stored wrap.
    let _ = UnlockedKind::from(wrapped.clone());
    let _: UnlockedKind = wrapped.into();
}

fn main() {
    let _ = forge;
}
