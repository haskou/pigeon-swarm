// SPDX-License-Identifier: AGPL-3.0-only
//! A crate that cannot name the key protection charter cannot have one inferred from the
//! signature of a gated item either: the charter implements no constructor trait, so `Default`
//! is not satisfied (E0277).
use pigeon_platform::keystore::{OsKeychainSource, os_keychain_source};

fn source() -> OsKeychainSource {
    os_keychain_source(&Default::default())
}

fn main() {
    let _ = source;
}
