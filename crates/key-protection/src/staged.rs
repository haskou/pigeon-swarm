// SPDX-License-Identifier: AGPL-3.0-only
//! The one staged creation of a profile (spec section 3.15.7, "Order"; ADR 0008
//! section 2.10): the identity, a recovery and a link write their files through
//! [`create_staged`], and nothing else in the crate spells this order or the
//! undoing of its failure.
//!
//! Under the profile lock the caller holds: `begin` makes the keys at its tier
//! ([`KeyFileTier`]), the staging database is created, `fill` writes its first
//! records, the key file is created exclusively, and the staging database is
//! promoted (the commit). No path writes a key file before its staging database
//! exists. A failure is undone here, once: before the key-file write began only
//! the staging database goes; once it began ([`FailedAt::KeyFileBegun`]) the
//! one clearing of an incomplete creation runs first. A promotion whose sync
//! failed after the rename leaves the database at its path, and the key file
//! opens it ([`Left::ProfileThere`]). A `begin` that fails undoes nothing
//! ([`StagedFailure::Begin`]).

use std::borrow::Borrow;

use pigeon_crypto::local_protection::{database_key::DatabaseKey, protection::Protection};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    database::Database,
    error::{KeyFileError, StoreError},
    key_files::{KeyFile, KeyFiles, Locator},
};

use crate::{
    class::SetUpRefusal,
    clean_up::{Clearing, clear_a_leftover_key_file},
    handle::RootKeyHandle,
    ports::Ports,
    set_up::LinkedT1,
};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// What a `begin` hands to [`create_staged`] for the key file: the tier it
/// made the keys at and what that tier writes the key file from.
pub enum KeyFileTier<'lock> {
    /// T0: the locator of the key of the security chip and the key file, created
    /// exclusively, under the lock of the call.
    #[non_exhaustive]
    Hardware {
        /// The wraps the key file is created from.
        key_file: KeyFile,
        /// The state that finds the key of the chip.
        locator: Locator,
    },
    /// T1: the key file is written from its recorded attempt, which holds the
    /// profile lock until it is written.
    #[non_exhaustive]
    OsKeychain {
        /// The recorded attempt that writes the key file.
        linked: LinkedT1<'lock>,
    },
    /// T2, and the draft's own wraps of a link on the password-only tier: the key
    /// file is created exclusively from these wraps, under the lock of the call.
    /// Only this crate makes the variant, so no caller writes a T2 key file where
    /// the first-run selection gave T1 (ADR 0008 section 2.3 rule 3).
    #[non_exhaustive]
    PasswordOnly {
        /// The wraps the key file is created from.
        key_file: KeyFile,
    },
}

impl KeyFileTier<'_> {
    /// The password-only tier over `key_file`, for the test scene that writes the
    /// profile a draft activation would write.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn password_only_for_tests(key_file: KeyFile) -> Self {
        Self::PasswordOnly { key_file }
    }
}

/// The keys a new profile is made with: the handle of the root key, which the
/// records seal the seed under, the database key of its staging database, and
/// the protection of the root key's new wrap.
pub(crate) struct NewKeys {
    /// The root key the staging records are sealed under.
    pub(crate) key: RootKeyHandle,
    /// The key of the staging database, which becomes the database.
    pub(crate) database_key: DatabaseKey,
    /// The protection of the wrap the creation sealed and opened again.
    pub(crate) protection: Protection,
}

impl Borrow<DatabaseKey> for NewKeys {
    fn borrow(&self) -> &DatabaseKey {
        &self.database_key
    }
}

/// The step a staged creation failed at, which decides what is undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedAt {
    /// The staging database could not be created or filled: no key file of this
    /// creation was begun.
    BeforeTheKeyFile,
    /// The key-file write was refused before its first write (a locator or key
    /// file of another kind, the lock of another database, a refusal of the
    /// attempt list): the one failure the password-only choice may fall to T2
    /// from.
    KeyFileRefused,
    /// Another creator's key file was there first: nothing of this creation was
    /// written but its staging database.
    KeyFileLost,
    /// The key-file write began and failed, or the promotion failed: the key file
    /// may be beside the staging database.
    KeyFileBegun,
}

/// What the undoing of a failed creation left at the path.
#[derive(Debug)]
pub enum Left {
    /// Nothing a creation left.
    Nothing,
    /// A database file is at the path (a promotion whose sync failed after the
    /// rename): it and the key file that opens it are kept.
    ProfileThere,
    /// A file could not be removed; the next creation at the path clears it.
    Stuck(StoreError),
}

/// A staged creation that failed after its keys were made, and what its undoing
/// left. Carries no key, password or seed.
#[derive(Debug)]
pub struct Failed {
    /// The step it failed at.
    pub at: FailedAt,
    /// The store error of that step.
    pub error: StoreError,
    /// What is left at the path.
    pub left: Left,
}

/// How [`create_staged`] failed.
#[derive(Debug)]
pub enum StagedFailure<E> {
    /// `begin` failed: nothing was written but, on T1, the entry of its attempt.
    Begin(E),
    /// A step after the keys failed and was undone.
    Staged(Failed),
}

/// The key file of a staged creation on its way: T0 and T2 hold the lock
/// themselves, T1 holds it in its attempt.
enum PendingKeyFile<'lock> {
    /// T0 with the locator of its key, T2 without one.
    WithoutAnAttempt {
        key_file: KeyFile,
        locator: Option<Locator>,
        lock: &'lock mut ProfileLock,
    },
    OsKeychain(LinkedT1<'lock>),
}

impl PendingKeyFile<'_> {
    /// Step 2: the staging database, under the lock this key file will be written
    /// under.
    fn create_staging_database(
        &mut self,
        files: &KeyFiles<'_>,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        match self {
            Self::WithoutAnAttempt { lock, .. } => files.create_staging_database(lock, key),
            Self::OsKeychain(linked) => linked.create_staging_database(files, key),
        }
    }

    /// Step 4: the key file, exclusively. The borrow of the lock ends here.
    fn write(self, files: &KeyFiles<'_>) -> Result<(), StoreError> {
        match self {
            Self::WithoutAnAttempt {
                key_file,
                locator,
                lock,
            } => files.create(
                lock,
                &key_file,
                locator.as_ref(),
                &KeyProtectionCharter::mint(),
            ),
            Self::OsKeychain(linked) => linked.write_key_files(files),
        }
    }
}

/// Creates the staging database of a new profile, fills it, writes its key file
/// beside it and promotes it, undoing a failed step (the module documentation
/// holds the order). `begin` makes the keys under `lock` and returns the
/// key-file tier with `M`, the staging database key; `fill` writes the records.
///
/// # Errors
/// [`StagedFailure::Begin`] or [`StagedFailure::Staged`].
pub fn create_staged<M: Borrow<DatabaseKey>, E>(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    ports: &Ports<'_>,
    begin: impl FnOnce(&mut ProfileLock) -> Result<(KeyFileTier<'_>, M), E>,
    fill: impl FnOnce(&Database, &M) -> Result<(), StoreError>,
) -> Result<M, StagedFailure<E>> {
    let (tier, made) = begin(&mut *lock).map_err(StagedFailure::Begin)?;
    let pending = match tier {
        KeyFileTier::OsKeychain { linked } => PendingKeyFile::OsKeychain(linked),
        KeyFileTier::Hardware { key_file, locator } => PendingKeyFile::WithoutAnAttempt {
            key_file,
            locator: Some(locator),
            lock: &mut *lock,
        },
        KeyFileTier::PasswordOnly { key_file } => PendingKeyFile::WithoutAnAttempt {
            key_file,
            locator: None,
            lock: &mut *lock,
        },
    };
    let written = write_the_files(files, pending, made.borrow(), |database| {
        fill(database, &made)
    })
    // The commit: after it the database is at its path, and a failed sync of it is
    // still an error, with the key file kept beside the database.
    .and_then(|()| {
        files
            .promote_staging(lock)
            .map_err(|error| (FailedAt::KeyFileBegun, error))
    });
    match written {
        Ok(()) => Ok(made),
        Err((at, error)) => {
            let left = undo(files, lock, ports, at);
            Err(StagedFailure::Staged(Failed { at, error, left }))
        }
    }
}

/// Steps 2 to 4: the staging database filled and closed, then the key file.
fn write_the_files(
    files: &KeyFiles<'_>,
    mut pending: PendingKeyFile<'_>,
    key: &DatabaseKey,
    fill: impl FnOnce(&Database) -> Result<(), StoreError>,
) -> Result<(), (FailedAt, StoreError)> {
    let before = |error| (FailedAt::BeforeTheKeyFile, error);
    let database = pending
        .create_staging_database(files, key)
        .map_err(before)?;
    fill(&database).map_err(before)?;
    drop(database);
    pending
        .write(files)
        .map_err(|error| (step_of_the_key_file_write(&error), error))
}

/// The step a failed key-file write counts as: a refusal before its first write
/// (the refusals of the attempt list and of a stale locator, another database's
/// lock, another kind of key file), another creator's key file, or a failure once
/// the write began.
fn step_of_the_key_file_write(error: &StoreError) -> FailedAt {
    let refused = SetUpRefusal::of_store_error(error).is_some()
        || matches!(
            error,
            StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase | KeyFileError::KindMismatch)
        );
    if refused {
        FailedAt::KeyFileRefused
    } else if matches!(error, StoreError::KeyFile(KeyFileError::AlreadyExists)) {
        FailedAt::KeyFileLost
    } else {
        FailedAt::KeyFileBegun
    }
}

/// The undoing of a creation that failed at `at`, under `lock`: the staging
/// database alone before the key-file write began, the one clearing of an
/// incomplete creation and then the staging database once it began. A file that
/// cannot go is logged by class and returned, never hidden.
fn undo(files: &KeyFiles<'_>, lock: &mut ProfileLock, ports: &Ports<'_>, at: FailedAt) -> Left {
    let undone = match at {
        // The staging file holds nothing a retry needs.
        FailedAt::BeforeTheKeyFile | FailedAt::KeyFileRefused | FailedAt::KeyFileLost => {
            files.remove_staging(lock).map(|()| Clearing::Cleared)
        }
        // A database at the path (a sync that failed after the rename) is
        // refused by the clearing and kept with the key file that opens it;
        // without a key file only the staging database is left.
        FailedAt::KeyFileBegun => clear_a_leftover_key_file(files, lock, ports)
            .and_then(|clearing| files.remove_staging(lock).map(|()| clearing)),
    };
    match undone {
        Ok(Clearing::Cleared) => Left::Nothing,
        Ok(Clearing::ProfileThere) => Left::ProfileThere,
        Err(leftover) => {
            tracing::warn!(%leftover, "a file of a creation that failed could not be removed");
            Left::Stuck(leftover)
        }
    }
}

#[cfg(test)]
mod tests;
