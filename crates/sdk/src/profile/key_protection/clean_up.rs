// SPDX-License-Identifier: AGPL-3.0-only
//! The clean-up of the T1 attempt list of a profile path (ADR 0008 section
//! 2.10; spec section 3.15.7, the points P0 to P4 below), and
//! the one SDK clearing of an incomplete creation, which it follows
//! ([`clear_incomplete_creation`]).
//!
//! The one SDK call of `KeyFiles::clean_up_attempts`, always with the T1 store
//! of the [`Environment`] (whatever the kind of the key file: a list inherited
//! from an earlier attempt can sit beside a later T0 or T2 profile), never asked
//! whether the store is there and never gated on a selection. Where it runs:
//!
//! - P1, an open: after a successful unlock and the removal of the stray
//!   locators, as the last step before the profile is handed out; never after a
//!   creation, in a confirmation by password or on an open that was refused;
//! - P2, a creation: before each T1 record, after the selection said T1 (there
//!   is no key file on that branch);
//! - P3, a creation and an activation: after each clearing of an incomplete
//!   creation, also one that failed, never before one (finding F6: a run before
//!   the clearing drops a live entry, and the clearing then removes the locator
//!   that named it), and never after a clearing refused before any removal;
//! - P4: never while a recorded attempt lives (the attempt holds the only
//!   borrow of the lock).
//!
//! It never fails what it runs in: the result of the open or the set-up is fixed
//! before it runs, and only the class of a failure and the counts of the report
//! are logged, never a name, a path or a byte of the store.

use pigeon_platform::error_chain::chain_text;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{CleanUpReport, IncompleteCreation, KeyFiles},
};

use super::super::{Environment, held_lock::HeldLock};

/// What the one clearing of an incomplete creation found at a profile path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clearing {
    /// Nothing a creation left is at the path any more (a T1 locator whose name
    /// could not be listed may stay, logged by class), and the clean-up ran.
    Cleared,
    /// A profile is at the path: a database file, or a key file without its
    /// staging database (a database moved away). Nothing was removed and no
    /// clean-up ran.
    ProfileThere,
}

/// Why the one clearing of an incomplete creation failed. The two classes differ in what the
/// caller may tell the user: after [`ClearingError::Unread`] nothing was removed and nothing is
/// known of the files; after [`ClearingError::NotRemoved`] they were proved a leftover and a
/// removal failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClearingError {
    /// A name of the path could not be read, so nothing was proved, removed or cleaned up.
    #[error("a name at the profile path could not be read, so nothing was removed")]
    Unread(#[source] StoreError),
    /// The files were proved the leftover of a creation and a removal failed (after the
    /// clean-up).
    #[error("a file of the incomplete creation could not be removed")]
    NotRemoved(#[source] StoreError),
}

impl From<ClearingError> for StoreError {
    fn from(error: ClearingError) -> Self {
        match error {
            ClearingError::Unread(store) | ClearingError::NotRemoved(store) => store,
        }
    }
}

/// Clears an incomplete creation at the path of `files` under `lock`, then runs
/// the clean-up (P3): the one SDK call of `KeyFiles::clear_incomplete_creation`,
/// for the creation of a profile (before it reads the key file, and in its error
/// arm once its key-file write began) and for the activation of a new device
/// alike. The files decide, never a failed unlock: a database file or a key file
/// without its staging database is a profile, which nothing here removes, and
/// the clean-up never follows such a refusal. A T1 locator whose name cannot be
/// listed stays in its file and the clearing counts as done (ADR 0008 section
/// 2.10); only its class is logged.
///
/// # Errors
///
/// With nothing removed and no clean-up: [`ClearingError::Unread`] when a name of the
/// path cannot be read. After the clean-up: [`ClearingError::NotRemoved`] for the other
/// errors of the clearing (`StoreError::Io` of a file that could not go).
pub(crate) fn clear_incomplete_creation(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
) -> Result<Clearing, ClearingError> {
    if find_a_leftover(files)
        .map_err(ClearingError::Unread)?
        .is_none()
    {
        return Ok(Clearing::ProfileThere);
    }
    let cleared = files.clear_incomplete_creation(lock);
    // After the clearing, also one that failed, never before it (finding F6).
    clean_up_under_lock(files, lock, environment);
    match cleared {
        Ok(()) => Ok(Clearing::Cleared),
        Err(
            error @ StoreError::KeyFile(
                KeyFileError::LocatorUnusable
                | KeyFileError::AttemptListFull
                | KeyFileError::AttemptListMalformed,
            ),
        ) => {
            tracing::warn!(error = %chain_text(&error), "a key store locator left at this path is kept");
            Ok(Clearing::Cleared)
        }
        Err(error) => Err(ClearingError::NotRemoved(error)),
    }
}

/// The clearing of a creation (spec section 3.15.7,
/// *Clearing order*): [`clear_incomplete_creation`], only when the files show a
/// key file beside the staging database of a creation that did not finish, the
/// one leftover that blocks the path. Without a key file the creation's own
/// steps take what an earlier attempt left as before (the staging database is
/// removed, a stale locator of kind `0x10` is listed by the record or at the next
/// unlock), so the clean-up points of a creation stay those of the profile flow.
/// A profile at the path is left to the open with nothing removed
/// ([`Clearing::ProfileThere`]); [`Clearing::Cleared`] is also the answer when no
/// key file was there to clear.
///
/// # Errors
///
/// As [`clear_incomplete_creation`], and [`StoreError::Io`] when a name of the
/// path cannot be read.
pub(crate) fn clear_a_leftover_key_file(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
) -> Result<Clearing, StoreError> {
    match find_a_leftover(files)? {
        Some(IncompleteCreation::KeyFileBesideItsStaging) => {
            clear_incomplete_creation(files, lock, environment).map_err(StoreError::from)
        }
        Some(IncompleteCreation::WithoutKeyFile) => Ok(Clearing::Cleared),
        None => Ok(Clearing::ProfileThere),
    }
}

/// What a creation left at the path of `files`, or `None` when a profile is
/// there: a database file, or a key file without its staging database (a
/// database moved away), which no clearing removes. The one place the SDK reads
/// the refusals of the proof (spec section 3.15.7, *Clearing order*): the clearings and the
/// open that never creates both ask it. Reads only.
///
/// # Errors
///
/// [`StoreError::Io`] when a name of the path cannot be read.
pub(crate) fn find_a_leftover(
    files: &KeyFiles<'_>,
) -> Result<Option<IncompleteCreation>, StoreError> {
    match files.find_incomplete_creation() {
        Ok(found) => Ok(Some(found)),
        Err(
            StoreError::DatabaseFile | StoreError::KeyFile(KeyFileError::KeyFileWithoutDatabase),
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The clean-up of an open (P1) for the lock the handle holds. A handle without
/// the lock (only the play of a second process in a unit test) cleans nothing.
pub(in crate::profile) fn clean_up_key_store(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    environment: &Environment,
) {
    match lock {
        HeldLock::Held(held) => clean_up_under_lock(files, held, environment),
        #[cfg(test)]
        HeldLock::Shared {} => {}
    }
}

/// The clean-up under `lock`, the profile lock of the database `files` names:
/// the creation (P2) and the activation (P3) run it directly, the open through
/// [`clean_up_key_store`].
pub(crate) fn clean_up_under_lock(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one SDK clean-up of the T1 attempt list, with the T1 store of the environment (card PS-959, holder SL-HOLD-PS959-r3 P0)"
    )]
    let outcome = files.clean_up_attempts(lock, environment.os_keychain());
    match outcome {
        Ok(report) => report_kept_entries(report),
        Err(error) => tracing::warn!(
            error = %chain_text(&error),
            "the key store clean-up of this profile did not run; the next unlock tries again"
        ),
    }
}

/// Warns when a run kept an entry: its item may still be in the store, and the
/// next clean-up at this path tries it again. Counts only.
fn report_kept_entries(report: CleanUpReport) {
    if report.kept > 0 {
        tracing::warn!(
            retired = report.retired,
            dropped_live = report.dropped_live,
            kept = report.kept,
            stopped = report.stopped,
            "the key store clean-up kept entries of earlier set-ups; the next unlock tries again"
        );
    }
}
