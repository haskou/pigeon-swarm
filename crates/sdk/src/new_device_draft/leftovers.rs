// SPDX-License-Identifier: AGPL-3.0-only
//! The files of an activation that did not finish, and their clearing at the wipe of the draft
//! (ADR 0025 R19; spec section 3.15.7, *Lifetime* and *Clearing order*).
//!
//! The record holds the database path of each activation that returned
//! [`ActivationError::Leftover`](super::ActivationError::Leftover), written under the profile
//! lock of that path and forgotten by the next activation that passes step 1 there. Every exit
//! that erases the draft calls [`clear_recorded`], after the memory wipe: it re-proves each path
//! under its profile lock, so a path that now holds a profile, or a lock another handle holds,
//! is never cleared. The record, the report and the logs carry a path and a class only, never a
//! key, the password or a byte of a file.

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fmt,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

use pigeon_key_protection::clean_up::{Clearing, ClearingError, clear_incomplete_creation};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use super::drafter::Slots;
use crate::profile::environment::Environment;

/// Why the files of an activation that did not finish are still at a path: the only thing a
/// log carries of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a leftover file is either not removed or not checked: the two classes the user is told"
)]
pub enum LeftoverClass {
    /// The files were proved the leftover of an activation, and a removal failed.
    NotRemoved,
    /// The path could not be checked (its profile lock was held, or a name could not be
    /// read): nothing was removed, and no file may be named for removal.
    NotChecked,
}

/// The files of one activation that the wipe could not clear.
pub struct LeftoverFiles {
    database_path: PathBuf,
    class: LeftoverClass,
    directory: PathBuf,
    file_names: Vec<OsString>,
}

impl LeftoverFiles {
    /// The database path the activation took, exactly as it was given.
    #[must_use]
    pub fn database_path(&self) -> &Path {
        &self.database_path
    }

    /// The directory that holds the files of the profile: for a path proved the leftover, the one
    /// the names of [`LeftoverFiles::file_names`] are in (the parent of the canonical database
    /// path, which differs from the spelled one when the database path is a symlink); for a path
    /// that could not be checked, the parent of the path as it was given.
    #[must_use]
    pub fn profile_directory(&self) -> &Path {
        &self.directory
    }

    /// Why the files are still there.
    #[must_use]
    pub const fn class(&self) -> LeftoverClass {
        self.class
    }

    /// The names, in [`LeftoverFiles::profile_directory`], of the files the wipe clears at
    /// this path: the one list the clearing removes by. Empty unless
    /// the class is [`LeftoverClass::NotRemoved`]: a path that could not be checked may hold a
    /// live profile, and no file of it may be named for removal.
    #[must_use]
    pub fn file_names(&self) -> &[OsString] {
        &self.file_names
    }
}

/// The names of the files that the wipe clears at `database_path` (the key file, the staging
/// database and its journal), as the clearing of an incomplete creation names them; `None`
/// when the path cannot be resolved. Reads no file of the profile.
#[cfg(test)]
#[must_use]
pub(crate) fn leftover_file_names(database_path: &Path) -> Option<Vec<OsString>> {
    named_files(database_path).map(|(_, file_names)| file_names)
}

/// The directory and the names of the files that the wipe clears at `database_path`, both from
/// the one canonical base of the key files.
fn named_files(database_path: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    let files = KeyFiles::new(database_path, &PlatformFiles).ok()?;
    Some((
        files.profile_directory().to_path_buf(),
        files.incomplete_creation_file_names(),
    ))
}

impl fmt::Debug for LeftoverFiles {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeftoverFiles")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// Every recorded path the wipe could not clear; empty when nothing is left.
#[derive(Default)]
pub struct LeftoverReport {
    entries: Vec<LeftoverFiles>,
}

impl LeftoverReport {
    /// Whether every recorded path was cleared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The paths that were not cleared.
    pub fn iter(&self) -> impl Iterator<Item = &LeftoverFiles> {
        self.entries.iter()
    }
}

impl fmt::Debug for LeftoverReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.entries.iter()).finish()
    }
}

/// The database paths of the activations of one drafter that did not finish. The mutex is a
/// leaf: it is never held across a file operation, a profile lock or the lock of the draft.
#[derive(Default)]
pub(super) struct LeftoverRecord {
    paths: Mutex<BTreeSet<PathBuf>>,
}

impl LeftoverRecord {
    /// Records `database_path`, exactly as the activation took it.
    pub(super) fn insert(&self, database_path: &Path) {
        self.paths().insert(database_path.to_path_buf());
    }

    /// Forgets `database_path`: step 1 of an activation found nothing left there, or a profile.
    pub(super) fn forget(&self, database_path: &Path) {
        self.paths().remove(database_path);
    }

    /// Takes every recorded path out, so a concurrent wipe finds none to clear twice.
    fn take(&self) -> BTreeSet<PathBuf> {
        std::mem::take(&mut *self.paths())
    }

    /// Records a path again after its clearing did not finish.
    fn put_back(&self, database_path: PathBuf) {
        self.paths().insert(database_path);
    }

    fn paths(&self) -> std::sync::MutexGuard<'_, BTreeSet<PathBuf>> {
        self.paths.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The one clearing at a wipe: every recorded path is cleared under its profile lock, and the
/// paths that were not are recorded again and reported by class (the next exit or activation at
/// the path tries again). A path whose files are no leftover (a profile is there) is forgotten
/// and not reported.
pub(super) fn clear_recorded(slots: &Slots) -> LeftoverReport {
    let mut report = LeftoverReport::default();
    for database_path in slots.leftovers.take() {
        let Some(class) = clear_path(&database_path, slots.environment()) else {
            continue;
        };
        slots.leftovers.put_back(database_path.clone());
        report.entries.push(report_entry(database_path, class));
    }
    report
}

/// The report entry of a path that was not cleared. Files are named only for a path proved the
/// leftover whose directory and names can be built; any other path is reported as not checked.
pub(super) fn report_entry(database_path: PathBuf, class: LeftoverClass) -> LeftoverFiles {
    let named = match class {
        LeftoverClass::NotRemoved => named_files(&database_path),
        LeftoverClass::NotChecked => None,
    };
    match named {
        Some((directory, file_names)) => LeftoverFiles {
            database_path,
            class,
            directory,
            file_names,
        },
        None => LeftoverFiles {
            directory: spelled_directory(&database_path),
            database_path,
            class: LeftoverClass::NotChecked,
            file_names: Vec::new(),
        },
    }
}

/// The parent of `database_path` as it was given, `.` for a bare file name.
fn spelled_directory(database_path: &Path) -> PathBuf {
    database_path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Logs the class of each path a wipe that has no way to return it could not clear.
pub(super) fn log_not_cleared(report: &LeftoverReport) {
    for entry in report.iter() {
        tracing::warn!(
            class = ?entry.class(),
            "the files of a device activation that did not finish could not be cleared at the wipe"
        );
    }
}

/// The clearing of one recorded path, `None` when nothing of an activation is left at it. The
/// proof is read once, in the one clearing of an incomplete creation, under the profile lock.
fn clear_path(database_path: &Path, environment: &Environment) -> Option<LeftoverClass> {
    let mut lock = match ProfileLock::acquire(database_path) {
        Ok(lock) => lock,
        Err(LockError::AlreadyHeld | LockError::Io(_) | LockError::TargetRefused(_)) => {
            return Some(LeftoverClass::NotChecked);
        }
    };
    let Ok(files) = KeyFiles::with_kdf_cost(database_path, &PlatformFiles, environment.kdf_cost())
    else {
        return Some(LeftoverClass::NotChecked);
    };
    match clear_incomplete_creation(&files, &mut lock, &environment.ports()) {
        Ok(Clearing::Cleared | Clearing::ProfileThere) => None,
        Err(ClearingError::Unread(_)) => Some(LeftoverClass::NotChecked),
        Err(ClearingError::NotRemoved(_)) => Some(LeftoverClass::NotRemoved),
    }
}
