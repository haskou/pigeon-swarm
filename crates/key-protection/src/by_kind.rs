// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock of a root key, dispatched by the kind byte of its key file (ADR
//! 0008 section 2.7 rule 4).
//!
//! `none` (T2) opens with the password alone; `os-keychain` (T1) with the
//! password and the factor of the T1 store of the [`Ports`], `macos-se-hybrid`
//! (T0) with the password and the factor of its security chip, both over the
//! locator the store read for this key file, byte for byte; any other kind is a
//! temporary `WrongAdapter` and no other kind is tried. The store is never
//! asked whether it is there at an unlock, and no failure of any class removes
//! or changes anything: the caller stores a raised wrap and removes the strays
//! only after a success.

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{
        Unlocked,
        factor_modes::{FactorAccess, unlock_with_factor},
        unlock_password_only,
    },
    password::Password,
};
use pigeon_platform::keystore::{FactorKind, FactorSource, KeyLocator, TemporaryReason};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{KeyFile, KeyFiles, Locator},
};

use crate::{
    error::{KeyProtectionError, temporary},
    held_lock::FileLock,
    ports::Ports,
    security_chip::ask_with_a_stored_key,
};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// Opens the root key of the key file of `files` with `password`, by its kind;
/// `locator` is the one `read_for_unlock` returned with it (none for T2). Errors:
/// `Protection` (one error for a wrong password and a wrong factor),
/// `WrongAdapter` for a kind this build does not unlock, `Store`
/// (`LocatorUnusable`) for a T0 or T1 file without locator.
pub(crate) fn unlock_root_key(
    files: &KeyFiles<'_>,
    lock: &mut dyn FileLock,
    key_file: &KeyFile,
    locator: Option<&Locator>,
    password: &Password,
    ram: RamPolicy,
    ports: &Ports<'_>,
) -> Result<Unlocked, KeyProtectionError> {
    let with_the_factor = |source: &dyn FactorSource, locator: &KeyLocator| {
        let unlocked = ports.with(|unlock_environment| {
            unlock_with_factor(
                &key_file.root_key,
                Some(password),
                FactorAccess::new(source, locator),
                ram,
                ports.raise_starts,
                unlock_environment,
                &KeyProtectionCharter::mint(),
            )
        })?;
        Ok(unlocked)
    };
    match FactorKind::from_id(key_file.factor_kind()) {
        Some(FactorKind::None) => {
            let unlocked = ports.with(|unlock_environment| {
                unlock_password_only(
                    &key_file.root_key,
                    password,
                    ram,
                    ports.raise_starts,
                    unlock_environment,
                    &KeyProtectionCharter::mint(),
                )
            })?;
            Ok(unlocked)
        }
        Some(kind @ FactorKind::OsKeychain) => {
            with_the_factor(ports.os_keychain.source(), &key_locator(kind, locator)?)
        }
        Some(kind @ FactorKind::MacosSeHybrid) => {
            let locator = key_locator(kind, locator)?;
            ask_with_a_stored_key(files, lock, || {
                with_the_factor(ports.security_chip.source(), &locator)
            })
        }
        _ => Err(temporary(TemporaryReason::WrongAdapter)),
    }
}

/// The locator of a key file of `kind` as the store decoded it: its payload,
/// byte for byte, finds the T1 item or the key of the chip. A missing locator or
/// one of another kind is key loss (the store already refuses both at its read).
pub(crate) fn key_locator(
    kind: FactorKind,
    locator: Option<&Locator>,
) -> Result<KeyLocator, KeyProtectionError> {
    match locator {
        Some(locator) if locator.kind() == kind.id() => {
            Ok(KeyLocator::new(locator.payload().to_vec()))
        }
        _ => Err(StoreError::KeyFile(KeyFileError::LocatorUnusable).into()),
    }
}

#[cfg(test)]
mod tests {
    use pigeon_platform::keystore::FactorKind;
    use pigeon_store::{
        error::{KeyFileError, StoreError},
        key_files::Locator,
    };

    use super::{KeyProtectionError, key_locator};

    /// ADR 0008 section 2.10: the state that finds the key of a kind is the payload
    /// of a locator of that kind and of no other; a missing locator or one of
    /// another kind is the unusable locator that an unlock reads as key loss.
    #[test]
    fn the_locator_of_a_key_file_is_the_payload_of_a_locator_of_its_kind() {
        let kinds = [FactorKind::OsKeychain, FactorKind::MacosSeHybrid];
        for (kind, other) in [(kinds[0], kinds[1]), (kinds[1], kinds[0])] {
            let own = Locator::new(kind.id(), b"a name".to_vec()).unwrap();
            let another = Locator::new(other.id(), b"a name".to_vec()).unwrap();

            assert_eq!(key_locator(kind, Some(&own)).unwrap().bytes(), b"a name");
            for locator in [None, Some(&another)] {
                let error = key_locator(kind, locator).err().expect("refused");

                assert!(
                    matches!(
                        error,
                        KeyProtectionError::Store(StoreError::KeyFile(
                            KeyFileError::LocatorUnusable
                        ))
                    ),
                    "{kind:?} {locator:?}: {error:?}"
                );
            }
        }
    }
}
