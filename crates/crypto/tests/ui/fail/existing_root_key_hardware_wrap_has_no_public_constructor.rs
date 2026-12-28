// SPDX-License-Identifier: AGPL-3.0-only
// The token of a checked move onto a hardware key is minted only by
// `rewrap_onto_new_hardware_key`; another crate builds none by a constructor. The
// struct expression is `existing_root_key_hardware_wrap_has_no_struct_literal.rs`:
// rustc stops before its privacy check when it reports the missing `new` here.
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::hardware_key::ExistingRootKeyHardwareWrap;
use pigeon_platform::keystore::KeyLocator;

fn constructed(
    wrap: WrappedRootKey,
    replaced: WrappedRootKey,
    database_key: WrappedDatabaseKey,
    locator: KeyLocator,
) -> ExistingRootKeyHardwareWrap {
    ExistingRootKeyHardwareWrap::new(wrap, replaced, database_key, locator)
}

fn main() {
    let _ = constructed;
}
