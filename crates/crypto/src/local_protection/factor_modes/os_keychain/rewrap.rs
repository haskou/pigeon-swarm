// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 re-wrap of an existing root key (card PS-973, holder SL-HOLD-PS973
//! notes 2/7 and 4/7): what a move of a password-only profile onto T1, and the
//! link of a new device whose draft holds a T2 wrap (card PS-959), need. The
//! T1 set-up of a new profile makes a new root key and cannot serve them: the
//! stored database key opens only under the existing one.
//!
//! The order is fixed (holder H2, steps s1 to s11):
//!
//! - s1, nothing made, no derivation, no adapter call but `kind`: a password
//!   built for a new wrap, an adapter of kind `os-keychain`, an attempt that
//!   names an item (the checks of the set-up), then a current wrap of mode
//!   password only and kind `none`. A T0, T1 or no-password current wrap is
//!   refused here, before Argon2, until a card needs it;
//! - s2, the proving open of the current wrap with the password, the open of a
//!   password change (ADR 0002 section 2.7, always `RamPolicy::Checked`):
//!   never the raise path of an unlock and never the upgrade gate. A wrong
//!   password stops here, and the store is asked nothing (holder finding F1);
//! - s3, the given wrapped database key must open under that root key; the
//!   opened key is dropped at once. A database key of another profile stops
//!   here, before the store is asked (holder finding F3);
//! - s4 to s10, the shared steps of the parent module: one context of row 20
//!   per value (ADR 0013, as amended by this card), the value, `create`, the
//!   two read-backs, the new wrap (mode password and factor, kind `0x10`, the
//!   `m` of the current header and its authenticated `pinned`, holder finding
//!   F2; fresh hedged salt and nonce), and the removal of the stored item on
//!   any failure after `create`;
//! - s11, the token: the new wrap, the two wraps checked, the attempt.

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
