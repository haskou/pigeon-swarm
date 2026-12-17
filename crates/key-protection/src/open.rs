// SPDX-License-Identifier: AGPL-3.0-only
//! The first half of an open and its last step (ADR 0028 section 2.5.8):
//! [`unlock_or_create`] unlocks the key files that are there or, for an intent
//! that may create and a caller's seed, creates the profile; a creation first
//! clears an earlier one's key file, an intent that never creates refuses it.
//! The files decide, never a failed unlock. [`clean_up_after_open`] is the last
//! step, so a refused open leaves every key file as it found it.

use std::path::Path;

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{UnlockedKind, protection::Protection},
    seed::Seed,
};
use pigeon_store::{
    database::Database,
    error::{KeyFileError, StoreError},
    key_files::{IncompleteCreation, KeyFiles},
};

use crate::{
    clean_up::{clean_up_key_store, clear_a_leftover_key_file, find_a_leftover},
    create::create,
    error::KeyProtectionError,
    handle::RootKeyHandle,
    held_lock::HeldLock,
    key_unlock::{Attempt, remove_other_locators, unlock},
    ports::Ports,
    set_up::StagingRecords,
};

/// What the open is for, as far as the key files are concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the intents of an open (create when missing, create only, never create, never create and try anyway), which each decide the clearing, the refusals and the memory check before the key file is read"
)]
pub enum OpenIntent {
    /// Open the profile, or create it when there is none.
    OpenOrCreate,
    /// Create the profile: one that exists is refused.
    CreateNew,
    /// Open the profile: never create one, and refuse an incomplete creation.
    OpenExisting,
    /// As [`OpenIntent::OpenExisting`], after the user chose Try anyway on a
    /// refusal for memory: the root-key derivation of this one unlock ignores
    /// the memory reading (ADR 0002 section 2.4.1, rules a to d). The raise of
    /// the same unlock is checked.
    OpenExistingTryingAnyway,
}

impl OpenIntent {
    /// The memory policy of the root-key derivation of the unlock of this
    /// open: `Proceed` only for [`OpenIntent::OpenExistingTryingAnyway`].
    const fn ram_policy(self) -> RamPolicy {
        match self {
            Self::OpenExistingTryingAnyway => RamPolicy::Proceed,
            Self::OpenOrCreate | Self::CreateNew | Self::OpenExisting => RamPolicy::Checked,
        }
    }
}

/// What a creation writes and from which seed: the caller's seed and the records
/// its staging database holds from its first moment.
pub struct Creation<'a> {
    /// The caller's seed: the account of the new profile.
    pub seed: &'a Seed,
    /// The records written into the staging database with the handle of the new
    /// root key.
    pub records: StagingRecords<'a>,
}

/// What the unlock or the creation hands to the rest of the open.
pub struct Opened {
    /// The handle of the root key.
    pub key: RootKeyHandle,
    /// The open database.
    pub database: Database,
    /// The token of the unlock that opened (`None` for a profile just created,
    /// which has no stray locator to remove).
    pub token: Option<UnlockedKind>,
    /// The protection of the wrap whose tag verified in this process.
    pub protection: Protection,
}

/// The first half of an open, under the lock the caller holds: see the module
/// documentation. `creation` is the caller's seed with the records of a new
/// profile; without it an open that finds no profile fails with `NoProfile`.
///
/// # Errors
/// Those of the unlock and of the creation; `AlreadyExists` for
/// [`OpenIntent::CreateNew`] over a profile; `IncompleteCreation` for
/// [`OpenIntent::OpenExisting`] and [`OpenIntent::OpenExistingTryingAnyway`]
/// over the files of an unfinished creation.
pub fn unlock_or_create(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    database_path: &Path,
    typed: &str,
    intent: OpenIntent,
    creation: Option<&Creation<'_>>,
    ports: &Ports<'_>,
) -> Result<Opened, KeyProtectionError> {
    match intent {
        OpenIntent::OpenOrCreate | OpenIntent::CreateNew => {
            clear_before_a_creation(files, lock, ports)?;
        }
        OpenIntent::OpenExisting | OpenIntent::OpenExistingTryingAnyway => {
            refuse_an_incomplete_creation(files)?;
        }
    }
    match files.read_for_unlock() {
        Ok(_) if intent == OpenIntent::CreateNew => Err(KeyProtectionError::AlreadyExists),
        Ok((key_file, locator)) => {
            let attempt = Attempt {
                typed,
                ram: intent.ram_policy(),
            };
            let (key, database, token) = unlock(
                files,
                lock,
                &key_file,
                locator.as_ref(),
                attempt,
                database_path,
                ports,
            )?;
            Ok(Opened {
                key,
                database,
                token: Some(token),
                protection: token.protection(),
            })
        }
        Err(StoreError::KeyFile(KeyFileError::NoProfile))
            if matches!(
                intent,
                OpenIntent::OpenExisting | OpenIntent::OpenExistingTryingAnyway
            ) =>
        {
            Err(StoreError::KeyFile(KeyFileError::NoProfile).into())
        }
        Err(StoreError::KeyFile(KeyFileError::NoProfile)) => {
            let creation = creation.ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
            create_new(files, lock, database_path, typed, creation, ports)
        }
        Err(error) => Err(error.into()),
    }
}

/// The last step of an open, so a refused open leaves every key file as it found
/// it: removes the stray locators of other key kinds and cleans up the attempt
/// list (ADR 0008 section 2.10). Neither fails the open.
pub fn clean_up_after_open(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    token: Option<UnlockedKind>,
    ports: &Ports<'_>,
) {
    let was_unlocked = token.is_some();
    remove_other_locators(files, lock, token);
    // The result of the open is fixed, and the run cannot change it (ADR 0008
    // section 2.10). A creation ran its own clean-up before its record.
    if was_unlocked {
        clean_up_key_store(files, lock, ports);
    }
}

/// The creation of a new profile under the lock of its path, for the arm of
/// [`unlock_or_create`] that found no profile. Errors: `AlreadyOpen` for a
/// handle without the lock (a test only), else those of the creation.
fn create_new(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    database_path: &Path,
    typed: &str,
    creation: &Creation<'_>,
    ports: &Ports<'_>,
) -> Result<Opened, KeyProtectionError> {
    // The key files of a new profile are written under its lock (spec section
    // 3.15.7, "Order"). A handle without the lock creates nothing: another
    // handle holds the file.
    let creation_lock = lock.profile_lock()?;
    let (key, database, protection) = create(
        files,
        creation_lock,
        typed,
        creation.seed,
        creation.records,
        database_path,
        ports,
    )?;
    Ok(Opened {
        key,
        database,
        token: None,
        protection,
    })
}

/// Refuses an incomplete creation for an open that never creates (spec section
/// 3.15.7, "Clearing order"), before the key file is read: the files of an
/// unfinished creation are told as their own error and nothing is removed. A
/// profile, a key file whose database moved and a path with no key file go on.
/// Errors: [`KeyProtectionError::IncompleteCreation`], [`KeyProtectionError::Store`].
fn refuse_an_incomplete_creation(files: &KeyFiles<'_>) -> Result<(), KeyProtectionError> {
    match find_a_leftover(files)? {
        Some(IncompleteCreation::KeyFileBesideItsStaging) => {
            Err(KeyProtectionError::IncompleteCreation)
        }
        Some(IncompleteCreation::WithoutKeyFile) | None => Ok(()),
    }
}

/// Clears a key file an earlier creation left beside its staging database (spec
/// section 3.15.7, "Lifetime") for the intents that may create, before the key
/// file is read: the files decide, never an unlock that failed. A profile at
/// the path is left as it is; a handle without the lock clears nothing. Errors:
/// [`KeyProtectionError::Store`] when the clearing failed, with nothing created.
fn clear_before_a_creation(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    ports: &Ports<'_>,
) -> Result<(), KeyProtectionError> {
    match lock.held_mut() {
        Some(held) => {
            clear_a_leftover_key_file(files, held, ports)?;
            Ok(())
        }
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
