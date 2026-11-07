// SPDX-License-Identifier: AGPL-3.0-only
//! Changing the local password of an existing profile (spec flow F05; ADR 0008
//! sections 2.7 rule 4 and 2.10; card PS-023, holder SL-HOLD-PS959 H1: "change
//! password goes through the key-protection module").
//!
//! The re-wrap is dispatched by the kind byte of the key file exactly as the
//! unlock is (`unlock`): `none` (T2) re-wraps under the new password alone
//! (`change_password`); `os-keychain` (T1) opens with the old password and the
//! factor of the store and re-wraps under the new password and the same factor
//! (`change_password_with_factor`), over the locator the store read for this key
//! file, byte for byte; any other kind is a temporary `WrongAdapter` and no
//! other kind is tried.
//!
//! What this changes and what it does not:
//!
//! - the key file is rewritten by one atomic write ([`KeyFiles::replace_root_key`]),
//!   under the profile lock the caller holds; the wrapped database key is carried
//!   over byte for byte, because the root key it is wrapped under does not change;
//! - the T1 item and the locator stay as they are: the factor is the same, only
//!   the password part of the wrap changes, so nothing is stored in or removed
//!   from the OS credential store;
//! - nothing is removed on any failure, and on every failure before the new key
//!   file is in place the old password stays valid: a wrong password or factor, a
//!   store that cannot answer now, a key loss, a new password that cannot be set
//!   and a write that failed before the rename end the call with the key file as it
//!   was;
//! - the one exception is the final sync of the directory after the rename: the
//!   file system port reports it as an error although the new wrap is already in
//!   place, so after such an error either password may be the valid one (the
//!   caller tells the user to try the new one first). The port contract says
//!   "unchanged" for every write error; it is on the PS-916 M5 list.

use pigeon_crypto::{
    local_protection::{WrappedRootKey, factor_modes::FactorAccess},
    password::Password,
};
use pigeon_platform::keystore::{FactorKind, TemporaryReason};
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator};

use super::{
    super::{Environment, ProfileError, held_lock::HeldLock},
    plan::temporary,
    unlock::t1_locator,
};

/// Re-wraps the root key of the key file of `files` under `new_password`, after
/// proving `current_password` (and, on T1, the factor), and stores the new wrap.
///
/// The checks run from the cheapest: the new password against the set-time rules
/// of ADR 0002 section 2.2 and the old one against the unlock rules, both before
/// the key file is read, then the dispatch by kind, whose first step is the
/// Argon2id derivation (and, on T1, the one call to the store).
///
/// # Errors
///
/// [`ProfileError::Password`] for a new password that cannot be set (too short,
/// too weak) or an old one that cannot be tried; [`ProfileError::Protection`] as
/// the crypto unlock answers (one error for a wrong password and a wrong factor,
/// key loss and temporary failures of the store with their class), and
/// `WrongAdapter` for a kind this build does not unlock; [`ProfileError::Store`]
/// when the key file cannot be read, has no locator when its kind needs one, or
/// cannot be written; [`ProfileError::AlreadyOpen`] for the lock-less handle of
/// the unit tests, which writes nothing.
pub(in crate::profile) fn change_password(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    (current, new): (&str, &str),
    environment: &Environment,
) -> Result<(), ProfileError> {
    let new_password = Password::for_set(new)?;
    let current_password = Password::for_unlock(current)?;
    let (key_file, locator) = files.read_for_unlock()?;
    let rewrapped = rewrap_root_key(
        &key_file,
        locator.as_ref(),
        (&current_password, &new_password),
        environment,
    )?;
    match lock {
        HeldLock::Held(held) => files.replace_root_key(held, &rewrapped)?,
        #[cfg(test)]
        HeldLock::Shared {} => return Err(ProfileError::AlreadyOpen),
    }
    Ok(())
}

/// The wrap of the root key of `key_file` under `new_password`, by the kind of
/// the key file. Nothing is written.
pub(in crate::profile) fn rewrap_root_key(
    key_file: &KeyFile,
    locator: Option<&Locator>,
    (current_password, new_password): (&Password, &Password),
    environment: &Environment,
) -> Result<WrappedRootKey, ProfileError> {
    let passwords = (current_password, new_password);
    match FactorKind::from_id(key_file.factor_kind()) {
        Some(FactorKind::None) => rewrap_password_only(key_file, passwords, environment),
        Some(FactorKind::OsKeychain) => {
            rewrap_with_os_keychain(key_file, locator, passwords, environment)
        }
        _ => Err(temporary(TemporaryReason::WrongAdapter)),
    }
}

/// The T2 re-wrap: the password alone, no store is asked.
fn rewrap_password_only(
    key_file: &KeyFile,
    (current_password, new_password): (&Password, &Password),
    environment: &Environment,
) -> Result<WrappedRootKey, ProfileError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product password change of a T2 wrap, dispatched by its kind (card PS-023, holder SL-HOLD-PS959 H1)"
    )]
    let rewrapped = environment.with(|unlock_environment| {
        pigeon_crypto::local_protection::change_password(
            &key_file.root_key,
            current_password,
            new_password,
            unlock_environment,
        )
    })?;
    Ok(rewrapped)
}

/// The T1 re-wrap: the password and the factor of the store, over the locator the
/// store read for this key file, byte for byte. The item and the locator stay.
fn rewrap_with_os_keychain(
    key_file: &KeyFile,
    locator: Option<&Locator>,
    (current_password, new_password): (&Password, &Password),
    environment: &Environment,
) -> Result<WrappedRootKey, ProfileError> {
    let locator = t1_locator(locator)?;
    let access = FactorAccess::new(environment.os_keychain(), &locator);
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product password change of a T1 wrap, dispatched by its kind (card PS-023, holder SL-HOLD-PS959 H1)"
    )]
    let rewrapped = environment.with(|unlock_environment| {
        pigeon_crypto::local_protection::factor_modes::change_password_with_factor(
            &key_file.root_key,
            current_password,
            new_password,
            access,
            unlock_environment,
        )
    })?;
    Ok(rewrapped)
}
