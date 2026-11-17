// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock of a root key, dispatched by the kind byte of its key file (ADR
//! 0008 section 2.7 rule 4; holder SL-HOLD-PS959-r2 H10, SL-HOLD-PS959-r3 A7).
//!
//! `none` (T2) opens with the password alone; `os-keychain` (T1) with the
//! password and the factor of the T1 store of the [`Environment`], over the
//! locator the store read for this key file, byte for byte; any other kind is a
//! temporary `WrongAdapter` and no other kind is tried. The store is never asked
//! whether it is there at an unlock, and no failure of any class removes or
//! changes anything: the caller stores a raised wrap and removes the strays only
//! after a success.

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{
        Unlocked,
        factor_modes::{FactorAccess, unlock_with_factor},
        unlock_password_only,
    },
    password::Password,
};
use pigeon_platform::keystore::{FactorKind, KeyLocator, TemporaryReason};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{KeyFile, Locator},
};

use super::{super::Environment, super::ProfileError, plan::temporary};

/// Opens the root key of `key_file` with `password`, by its kind. `locator` is
/// the locator [`KeyFiles::read_for_unlock`](pigeon_store::key_files::KeyFiles::read_for_unlock)
/// returned with it (none for T2).
///
/// # Errors
///
/// [`ProfileError::Protection`] as the crypto unlock answers (one error for a
/// wrong password and a wrong factor; key loss and temporary failures of the
/// store with their class); `WrongAdapter` for a kind this build does not
/// unlock; [`ProfileError::Store`] with `LocatorUnusable` (key loss) for a T1
/// key file without its locator.
pub(in crate::profile) fn unlock_root_key(
    key_file: &KeyFile,
    locator: Option<&Locator>,
    password: &Password,
    ram: RamPolicy,
    environment: &Environment,
) -> Result<Unlocked, ProfileError> {
    match FactorKind::from_id(key_file.factor_kind()) {
        Some(FactorKind::None) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "the one product unlock of a T2 wrap, dispatched by its kind (card PS-959, holder SL-HOLD-PS959-r3 A7)"
            )]
            let unlocked = environment.with(|unlock_environment| {
                unlock_password_only(&key_file.root_key, password, ram, unlock_environment)
            })?;
            Ok(unlocked)
        }
        Some(FactorKind::OsKeychain) => {
            let locator = t1_locator(locator)?;
            let access = FactorAccess::new(environment.os_keychain(), &locator);
            #[expect(
                clippy::disallowed_methods,
                reason = "the one product unlock of a T1 wrap, dispatched by its kind (card PS-959, holder SL-HOLD-PS959-r3 A7)"
            )]
            let unlocked = environment.with(|unlock_environment| {
                unlock_with_factor(
                    &key_file.root_key,
                    Some(password),
                    access,
                    ram,
                    unlock_environment,
                )
            })?;
            Ok(unlocked)
        }
        _ => Err(temporary(TemporaryReason::WrongAdapter)),
    }
}

/// The locator of a T1 key file as the store decoded it: its payload, byte for
/// byte, is the name of the item. A missing locator or one of another kind is
/// key loss (the store already refuses both at its read).
pub(super) fn t1_locator(locator: Option<&Locator>) -> Result<KeyLocator, ProfileError> {
    match locator {
        Some(locator) if locator.kind() == FactorKind::OsKeychain.id() => {
            Ok(KeyLocator::new(locator.payload().to_vec()))
        }
        _ => Err(StoreError::KeyFile(KeyFileError::LocatorUnusable).into()),
    }
}
