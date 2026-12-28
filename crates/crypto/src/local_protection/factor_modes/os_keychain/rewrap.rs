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
use crate::local_protection::WrappedRootKey;
use crate::local_protection::database_key::WrappedDatabaseKey;
use crate::local_protection::factor_modes::existing_root_key::open_existing_root_key;

/// Steps s1 to s11 of the module documentation, with the process state,
/// the clock, the password, the adapter and the environment of `inputs`.
pub(super) fn rewrap<'lock>(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    attempt: RecordedAttempt<'lock>,
    inputs: &T1Inputs<'_, '_>,
) -> Result<ExistingRootKeyT1Wrap<'lock>, LocalProtectionError> {
    let kind = check_before_anything_is_made(inputs.password, inputs.source, &attempt)?;
    let (root_key, carried) =
        open_existing_root_key(current, database_key, inputs.password, inputs.environment)?;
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
