// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 store comes only from `os_keychain_source()`.
use pigeon_platform::keystore::OsKeychainSource;

fn main() {
    let _source = OsKeychainSource {};
}
