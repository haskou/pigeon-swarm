// SPDX-License-Identifier: AGPL-3.0-only
// PS-973 (holder SL-HOLD-PS973 4/7 H7): the token of a checked T1 re-wrap is minted only by
// `rewrap_onto_os_keychain`; another crate builds none by a constructor. The struct expression
// is `existing_root_key_t1_wrap_has_no_struct_literal.rs`, because rustc stops before the
// privacy check of a struct expression when this file's missing `new` is reported (PS-976).
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_platform::keystore::RecordedAttempt;

fn constructed<'lock>(
    wrap: WrappedRootKey,
    replaced: WrappedRootKey,
    database_key: WrappedDatabaseKey,
    attempt: RecordedAttempt<'lock>,
) -> ExistingRootKeyT1Wrap<'lock> {
    ExistingRootKeyT1Wrap::new(wrap, replaced, database_key, attempt)
}

fn main() {
    let _ = constructed;
}
