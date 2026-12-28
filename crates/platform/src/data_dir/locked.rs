// SPDX-License-Identifier: AGPL-3.0-only
//! The exclusive lock of the data directory (ADR 0031 section 5.3 rule 1): one
//! process per data directory, so two processes with one key never sign as one
//! witness twice.
//!
//! [`prepare_locked`] and [`check_locked`] run, in order: the ancestor check, the
//! judgement of the directory on its descriptor, the lock, the sweep of the
//! temporaries of the node key files (a crash between the link and the unlink
//! of a create leaves a file with two names, which the entries check refuses),
//! and the entries check. The lock is taken once on the sidecar `node.lock`
//! inside the resolved directory (never through a link, never truncated or
//! removed) and never waits. The returned [`DataDirLock`] holds it until it is
//! dropped; the descriptor is not inherited by a child process. Linux only, as
//! the node and its key files: elsewhere both answer [`DataDirError::Unsupported`].

use std::fmt;
use std::path::{Path, PathBuf};

use pigeon_fsio::lock::HeldSidecar;

use super::{DataDir, DataDirError};

/// The held lock of one data directory. Dropping it releases the lock.
///
/// Only [`prepare_locked`] and [`check_locked`] make one; no `Clone`, `Default`
/// or struct literal, and no getter for the path. Every read and write of a node
/// key file takes it, so a node key file is never touched without the lock.
#[must_use]
pub struct DataDirLock {
    /// Kept only so the lock lives as long as the value.
    _held: HeldSidecar,
    /// The resolved data directory the lock was taken for.
    directory: PathBuf,
}

/// Shows nothing: the path names the data of the node.
impl fmt::Debug for DataDirLock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataDirLock")
            .finish_non_exhaustive()
    }
}

impl DataDirLock {
    /// The resolved data directory. Crate-private, so no other crate gets a
    /// path from a lock.
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }
}

/// [`super::prepare`] under the lock of the data directory: creates the
/// directory when it is missing, checks it, takes the lock, sweeps the
/// temporaries of the node key files and checks the entries.
///
/// # Errors
///
/// The errors of [`super::prepare`]; [`DataDirError::Locked`] when another
/// handle has the lock, [`DataDirError::Lock`] when the lock cannot be taken and
/// [`DataDirError::Sweep`] when a temporary cannot be removed.
pub fn prepare_locked(path: &Path) -> Result<(DataDir, DataDirLock), DataDirError> {
    #[cfg(target_os = "linux")]
    {
        locked_as(path, true, crate::place_check::effective_user())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataDirError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// [`super::check`] under the lock of the data directory, for the commands that
/// read a key file: creates no directory.
///
/// # Errors
///
/// The errors of [`prepare_locked`], and [`DataDirError::Missing`].
pub fn check_locked(path: &Path) -> Result<(DataDir, DataDirLock), DataDirError> {
    #[cfg(target_os = "linux")]
    {
        locked_as(path, false, crate::place_check::effective_user())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataDirError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// The work of `prepare_locked` and `check_locked`; `user` is a parameter as in
/// `prepare_as`.
#[cfg(target_os = "linux")]
pub(super) fn locked_as(
    path: &Path,
    create: bool,
    user: u32,
) -> Result<(DataDir, DataDirLock), DataDirError> {
    use super::unix::{open_judged_leaf, require_entries_of_trusted_owners};
    use crate::key_files::sweep_node_key_temporaries;

    let (resolved, leaf) = open_judged_leaf(path, create, user)?;
    let held = take_lock(path, &resolved)?;
    sweep_node_key_temporaries(path, &leaf, &resolved)?;
    require_entries_of_trusted_owners(path, &resolved, &leaf, user)?;
    let data_dir = DataDir {
        path: resolved.clone(),
    };
    let lock = DataDirLock {
        _held: held,
        directory: resolved,
    };
    Ok((data_dir, lock))
}

/// Opens the sidecar inside `resolved` and locks it once, without waiting.
#[cfg(target_os = "linux")]
fn take_lock(path: &Path, resolved: &Path) -> Result<HeldSidecar, DataDirError> {
    use pigeon_fsio::lock::{TryLockError, open_data_dir_lock};

    let refused = |source| DataDirError::Lock {
        path: path.to_owned(),
        source,
    };
    match open_data_dir_lock(resolved).map_err(refused)?.try_lock() {
        Ok(held) => Ok(held),
        Err(TryLockError::AlreadyHeld) => Err(DataDirError::Locked {
            path: path.to_owned(),
        }),
        Err(TryLockError::Io(error)) => Err(refused(error)),
    }
}

#[cfg(test)]
mod tests;
