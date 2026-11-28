// SPDX-License-Identifier: AGPL-3.0-only
//! The one staged creation of a profile (spec section 3.15.7, "Order"; ADR 0008
//! section 2.10): the identity, a recovery and a link write their files through
//! [`create_staged`], and nothing else in the crate spells this order or the
//! undoing of its failure.
//!
//! The order, under the profile lock the caller holds:
//!
//! 1. the caller's `begin` makes the keys at its tier and hands over what the
//!    key file needs ([`KeyFileTier`]): T2 the wraps, T1 the recorded attempt,
//!    which holds the lock until the key file is written;
//! 2. the staging database is created under that lock (refused beside a key file
//!    of any bytes);
//! 3. the caller's `fill` writes the records the new profile holds from its first
//!    moment into it, and it is closed;
//! 4. the key file is created exclusively (T2 `KeyFiles::create`, T1
//!    `KeyFiles::create_t1`);
//! 5. the staging database is promoted onto the database path, the commit.
//!
//! No path writes a key file before its staging database exists. A failure is
//! undone here, once, by the step it came from (spec section 3.15.7, "Order"):
//!
//! - before the key-file write began (a step 2 or 3 failure, a key file refused
//!   before its first write, another creator's key file) only the staging
//!   database goes ([`FailedAt::BeforeTheKeyFile`], [`FailedAt::KeyFileRefused`],
//!   [`FailedAt::KeyFileLost`]);
//! - once it began ([`FailedAt::KeyFileBegun`]: a key-file write that failed
//!   after it started, a failed promotion) the one clearing of an incomplete
//!   creation runs when a key file is beside the staging database, then the
//!   staging database goes. A promotion whose sync failed after the rename leaves
//!   the database at its path: the clearing refuses it, and the key file opens it
//!   ([`Left::ProfileThere`]).
//!
//! The keys, the tier and the refusals before the staging database are the
//! caller's: a `begin` that fails wrote nothing but, on T1, the entry of its
//! attempt, so nothing is undone ([`StagedFailure::Begin`]).

use std::borrow::Borrow;

use pigeon_crypto::local_protection::{RootKey, database_key::DatabaseKey};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    database::Database,
    error::{KeyFileError, StoreError},
    key_files::{KeyFile, KeyFiles},
};

use super::{
    super::Environment,
    class::SetUpRefusal,
    clean_up::{Clearing, clear_a_leftover_key_file},
    set_up::LinkedT1,
};

/// What a `begin` hands to [`create_staged`] for the key file: the tier it
/// made the keys at and what that tier writes the key file from.
pub(crate) enum KeyFileTier<'lock> {
    /// T1: the key file is written from its recorded attempt, which holds the
    /// profile lock until it is written.
    OsKeychain(LinkedT1<'lock>),
    /// T2, and the draft's own wraps of a link on the password-only tier: the key
    /// file is created exclusively from these wraps, under the lock of the call.
    PasswordOnly(KeyFile),
}

/// The keys a new profile is made with: the root key, which the records seal
/// the seed under, and the database key of its staging database.
pub(crate) struct NewKeys {
    /// The root key the staging records are sealed under.
    pub(crate) root_key: RootKey,
    /// The key of the staging database, which becomes the database.
    pub(crate) database_key: DatabaseKey,
}

impl Borrow<DatabaseKey> for NewKeys {
    fn borrow(&self) -> &DatabaseKey {
        &self.database_key
    }
}

/// The step a staged creation failed at, which decides what is undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailedAt {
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
pub(crate) enum Left {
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
pub(crate) struct Failed {
    /// The step it failed at.
    pub(crate) at: FailedAt,
    /// The store error of that step.
    pub(crate) error: StoreError,
    /// What is left at the path.
    pub(crate) left: Left,
}

/// How [`create_staged`] failed.
#[derive(Debug)]
pub(crate) enum StagedFailure<E> {
    /// `begin` failed: nothing was written but, on T1, the entry of its attempt.
    Begin(E),
    /// A step after the keys failed and was undone.
    Staged(Failed),
}

/// The key file of a staged creation on its way: T2 holds the lock itself, T1
/// holds it in its attempt.
enum PendingKeyFile<'lock> {
    PasswordOnly {
        key_file: KeyFile,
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
            Self::PasswordOnly { lock, .. } => files.create_staging_database(lock, key),
            Self::OsKeychain(linked) => linked.create_staging_database(files, key),
        }
    }

    /// Step 4: the key file, exclusively. The borrow of the lock ends here.
    fn write(self, files: &KeyFiles<'_>) -> Result<(), StoreError> {
        match self {
            Self::PasswordOnly { key_file, lock } => files.create(lock, &key_file, None),
            Self::OsKeychain(linked) => linked.write_key_files(files),
        }
    }
}

/// Creates the staging database of a new profile, fills it, writes its key file
/// beside it and promotes it, undoing what it wrote when a step fails (the
/// module documentation holds the order and the undoing).
///
/// `begin` makes the keys under `lock` and returns the tier of the key file with
/// the value `M`, which holds the database key of the staging database
/// (`Borrow<DatabaseKey>`) and comes back on success; `fill` writes the records
/// into the open staging database with `&M`. `lock` is the profile lock of the
/// database `files` names; the caller refused a database file and removed or
/// cleared what an earlier attempt left first.
///
/// # Errors
///
/// [`StagedFailure::Begin`] with the error of `begin`, or
/// [`StagedFailure::Staged`] with the step that failed, its store error and what
/// the undoing left.
pub(crate) fn create_staged<M: Borrow<DatabaseKey>, E>(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
    begin: impl FnOnce(&mut ProfileLock) -> Result<(KeyFileTier<'_>, M), E>,
    fill: impl FnOnce(&Database, &M) -> Result<(), StoreError>,
) -> Result<M, StagedFailure<E>> {
    let (tier, made) = begin(&mut *lock).map_err(StagedFailure::Begin)?;
    let pending = match tier {
        KeyFileTier::OsKeychain(linked) => PendingKeyFile::OsKeychain(linked),
        KeyFileTier::PasswordOnly(key_file) => PendingKeyFile::PasswordOnly {
            key_file,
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
            let left = undo(files, lock, environment, at);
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
fn undo(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
    at: FailedAt,
) -> Left {
    let undone = match at {
        // The staging file holds nothing a retry needs.
        FailedAt::BeforeTheKeyFile | FailedAt::KeyFileRefused | FailedAt::KeyFileLost => {
            files.remove_staging(lock).map(|()| Clearing::Cleared)
        }
        // A database at the path (a sync that failed after the rename) is
        // refused by the clearing and kept with the key file that opens it;
        // without a key file only the staging database is left.
        FailedAt::KeyFileBegun => clear_a_leftover_key_file(files, lock, environment)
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
