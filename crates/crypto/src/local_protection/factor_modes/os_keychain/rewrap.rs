// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 re-wrap of an existing root key, for the move of a password-only
//! profile onto T1 and the link of a new device whose draft holds a T2 wrap: a
//! new root key cannot serve them, since the stored database key opens only
//! under the existing one.
//!
//! The order is fixed: s1, the checks with nothing made (a current wrap of mode
//! password only and kind `none`; T0, T1 and no-password wraps are refused
//! before Argon2); s2, the proving open with the password, as a password change
//! (ADR 0002 section 2.7, `RamPolicy::Checked`), never the raise path or the
//! upgrade gate; s3, the given wrapped database key opens under that root key;
//! s4 to s10, the shared steps of the parent module (ADR 0013 row 20); s11, the
//! token. The steps in full: ADR 0008 section 2.10.2, `os_keychain/rewrap.rs`.

#[cfg(test)]
mod tests;

use pigeon_platform::keystore::RecordedAttempt;

use super::{
    ExistingRootKeyT1Wrap, T1Inputs, WrapTarget, check_before_anything_is_made,
    store_value_and_wrap,
};
use crate::error::LocalProtectionError;
use crate::local_protection::database_key::{WrappedDatabaseKey, open_database_key};
use crate::local_protection::engine;
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::local_protection::{RootKey, WrappedRootKey};

/// Steps s1 to s11 of the module documentation, with the process state,
/// the clock, the password, the adapter and the environment of `inputs`.
pub(super) fn rewrap<'lock>(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    attempt: RecordedAttempt<'lock>,
    inputs: &T1Inputs<'_, '_>,
) -> Result<ExistingRootKeyT1Wrap<'lock>, LocalProtectionError> {
    let kind = check_before_anything_is_made(inputs.password, inputs.source, &attempt)?;
    require_password_only(current)?;
    let (root_key, carried) =
        engine::open_password_only(current, inputs.password, inputs.environment)?;
    check_database_key(&root_key, database_key)?;
    let target = WrapTarget { kind, carried };
    let (wrap, attempt) = store_value_and_wrap(&root_key, attempt, target, inputs)?;
    drop(root_key);
    Ok(ExistingRootKeyT1Wrap {
        wrap,
        replaced: current.clone(),
        database_key: database_key.clone(),
        attempt,
    })
}

/// Step s1, the pair of the current wrap: mode password only and kind `none`
/// (tier T2), read from the strictly decoded wrap before any derivation. The
/// proving open checks the pair again with the mode gate.
fn require_password_only(current: &WrappedRootKey) -> Result<(), LocalProtectionError> {
    let wrap = &current.0;
    if wrap.mode == Mode::PasswordOnly && wrap.kind == FactorKindId::NONE {
        Ok(())
    } else {
        Err(LocalProtectionError::InputsDoNotMatchMode)
    }
}

/// Step s3: `database_key` opens under `root_key`, so the root key is the one
/// of this profile; the opened key is dropped (and zeroized) at once. A tag
/// that does not verify is [`LocalProtectionError::DatabaseKeyOfAnotherRootKey`]:
/// the password was right, the pair of files is not.
fn check_database_key(
    root_key: &RootKey,
    database_key: &WrappedDatabaseKey,
) -> Result<(), LocalProtectionError> {
    match open_database_key(root_key, database_key) {
        Ok(opened) => {
            drop(opened);
            Ok(())
        }
        Err(LocalProtectionError::WrongPasswordOrFactor) => {
            Err(LocalProtectionError::DatabaseKeyOfAnotherRootKey)
        }
        Err(other) => Err(other),
    }
}
