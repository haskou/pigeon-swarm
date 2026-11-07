// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 store comes only from `os_keychain_source()` (holder P24).
use pigeon_platform::keystore::OsKeychainSource;

fn main() {
    let _source = OsKeychainSource {};
}
