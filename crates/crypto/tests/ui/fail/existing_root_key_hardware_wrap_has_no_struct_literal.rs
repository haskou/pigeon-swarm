// SPDX-License-Identifier: AGPL-3.0-only
// The token of a checked move onto a hardware key is minted only by
// `rewrap_onto_new_hardware_key`; its fields are private, so another crate builds
// none by a struct expression (E0451).
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::hardware_key::ExistingRootKeyHardwareWrap;
use pigeon_platform::keystore::KeyLocator;

fn literal(
    wrap: WrappedRootKey,
    replaced: WrappedRootKey,
    database_key: WrappedDatabaseKey,
    locator: KeyLocator,
) -> ExistingRootKeyHardwareWrap {
    ExistingRootKeyHardwareWrap {
        wrap,
        replaced,
        database_key,
        locator,
    }
}

fn main() {
    let _ = literal;
}
