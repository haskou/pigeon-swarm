// SPDX-License-Identifier: AGPL-3.0-only
//! Changing the local password of an existing profile (spec flow F05; ADR 0008
//! sections 2.7 rule 4 and 2.10).
//!
//! A key file whose header claims another level or mode than the protection
//! the profile was opened with is refused before any derivation: a password
//! change keeps the kind and the mode. The re-wrap is dispatched by the kind
//! byte of the key file as the unlock is:
//! `none` (T2) re-wraps under the new password alone; `os-keychain` (T1) opens
//! with the old password and the store factor and re-wraps under the new
//! password and the same factor, over the locator the store read for this key
//! file; any other kind is a temporary `WrongAdapter`. The key file is
//! rewritten by one atomic write ([`KeyFiles::replace_root_key`]) under the
//! lock the caller holds, the wrapped database key carried over byte for byte;
//! the T1 item and locator stay. On every failure before the new key file is in
//! place the old password stays valid. The one exception is the final directory
//! sync after the rename: the port reports it as an error although the new wrap
//! is in place, so either password may be valid and the caller tells the user
//! to try the new one first.

use pigeon_crypto::{
    local_protection::{WrappedRootKey, factor_modes::FactorAccess, protection::Protection},
    password::Password,
};
use pigeon_platform::keystore::{FactorKind, TemporaryReason};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{KeyFile, KeyFiles, Locator},
};

use super::{
    super::{Environment, ProfileError, held_lock::HeldLock},
    plan::temporary,
    unlock::t1_locator,
};

/// The password a key file is under and the password it moves to. It borrows
/// both and derives nothing: a password is a secret.
pub(in crate::profile) struct PasswordChange<'a, P: ?Sized> {
    /// The password that unlocks the key file now.
    pub current: &'a P,
    /// The password the key file is wrapped under afterwards.
    pub new: &'a P,
}

/// Re-wraps the root key of the key file of `files` under the new password,
/// after proving the current one (and, on T1, the factor), and stores the new
/// wrap. The cheap checks run before the key file is read: the new password
/// against the set-time rules (ADR 0002 section 2.2), the old against the
/// unlock rules; a key file that claims another protection than `opened`, the
/// one the profile was opened with, is refused before any derivation. Errors:
/// `Password`, `Protection`, `Store` (`KindMismatch` for that key file),
/// `AlreadyOpen`.
pub(in crate::profile) fn change_password(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    typed: &PasswordChange<'_, str>,
    opened: Protection,
    environment: &Environment,
) -> Result<(), ProfileError> {
    let new_password = Password::for_set(typed.new)?;
    let current_password = Password::for_unlock(typed.current)?;
    let (key_file, locator) = files.read_for_unlock()?;
    // The claim is unauthenticated; it only refuses, and the tag of the
    // re-wrap's own open still decides (ADR 0008 section 2.9 rule 3).
    let claimed = key_file.root_key.claimed_protection();
    if (claimed.level(), claimed.mode()) != (opened.level(), opened.mode()) {
        return Err(StoreError::KeyFile(KeyFileError::KindMismatch).into());
    }
    let rewrapped = rewrap_root_key(
        &key_file,
        locator.as_ref(),
        &PasswordChange {
            current: &current_password,
            new: &new_password,
        },
        environment,
    )?;
    match lock {
        HeldLock::Held(held) => files.replace_root_key(held, &rewrapped)?,
        #[cfg(test)]
        HeldLock::Shared {} => return Err(ProfileError::AlreadyOpen),
    }
    Ok(())
}

/// The wrap of the root key of `key_file` under `passwords.new`, by the kind
/// of the key file. Nothing is written.
pub(in crate::profile) fn rewrap_root_key(
    key_file: &KeyFile,
    locator: Option<&Locator>,
    passwords: &PasswordChange<'_, Password>,
    environment: &Environment,
) -> Result<WrappedRootKey, ProfileError> {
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
    passwords: &PasswordChange<'_, Password>,
    environment: &Environment,
) -> Result<WrappedRootKey, ProfileError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product password change of a T2 wrap, dispatched by its kind"
    )]
    let rewrapped = environment.with(|unlock_environment| {
        pigeon_crypto::local_protection::change_password(
            &key_file.root_key,
            passwords.current,
            passwords.new,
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
    passwords: &PasswordChange<'_, Password>,
    environment: &Environment,
) -> Result<WrappedRootKey, ProfileError> {
    let locator = t1_locator(locator)?;
    let access = FactorAccess::new(environment.os_keychain(), &locator);
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product password change of a T1 wrap, dispatched by its kind"
    )]
    let rewrapped = environment.with(|unlock_environment| {
        pigeon_crypto::local_protection::factor_modes::change_password_with_factor(
            &key_file.root_key,
            passwords.current,
            passwords.new,
            access,
            unlock_environment,
        )
    })?;
    Ok(rewrapped)
}
