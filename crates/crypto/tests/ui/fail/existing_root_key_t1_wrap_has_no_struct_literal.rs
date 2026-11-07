// SPDX-License-Identifier: AGPL-3.0-only
// PS-973 (holder SL-HOLD-PS973 4/7 H7): the token of a checked T1 re-wrap is minted only by
// `rewrap_onto_os_keychain`; its fields are private, so another crate builds none by a struct
// expression (E0451). Split from `existing_root_key_t1_wrap_has_no_public_constructor.rs`
// (PS-976): in one file with a missing `new`, rustc does not report the private fields.
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_platform::keystore::RecordedAttempt;

fn literal<'lock>(
    wrap: WrappedRootKey,
    replaced: WrappedRootKey,
    database_key: WrappedDatabaseKey,
    attempt: RecordedAttempt<'lock>,
) -> ExistingRootKeyT1Wrap<'lock> {
    ExistingRootKeyT1Wrap {
        wrap,
        replaced,
        database_key,
        attempt,
    }
}

fn main() {
    let _ = literal;
}
