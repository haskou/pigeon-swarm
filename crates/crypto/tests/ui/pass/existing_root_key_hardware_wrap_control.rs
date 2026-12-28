// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the `existing_root_key_hardware_wrap_*` fail tests: with
//! the same imports, the token of a checked move onto a hardware key is nameable
//! and gives its parts by reference, so each fail test fails for the reason it
//! names.
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::hardware_key::ExistingRootKeyHardwareWrap;
use pigeon_platform::keystore::KeyLocator;

fn read(token: &ExistingRootKeyHardwareWrap) -> usize {
    let wrap: &WrappedRootKey = token.wrap();
    let replaced: &WrappedRootKey = token.replaced();
    let database_key: &WrappedDatabaseKey = token.database_key();
    let locator: &KeyLocator = token.locator();
    wrap.to_bytes().len()
        + replaced.to_bytes().len()
        + database_key.to_bytes().len()
        + locator.bytes().len()
}

fn main() {
    let _ = read;
}
