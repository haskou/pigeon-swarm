// SPDX-License-Identifier: AGPL-3.0-only
//! The lock sidecar `<db>.lock` of a profile database (ADR 0008 section 2.10,
//! ADR 0025 section 2.8.4): opened for writing, created owner-only, never
//! truncated, and locked by an advisory whole-file lock (`flock` on unix,
//! through [`File::try_lock`]) taken per open file description.
//!
//! [`open_lock_sidecar`] builds the sidecar path itself and mints a
//! [`LockSidecar`]; [`LockSidecar::try_lock`] spends it, so one open makes at
//! most one lock attempt, and a [`HeldSidecar`] proves the lock is held until it
//! is dropped. [`open_data_dir_lock`] does the same for the data directory of
//! the node, with its sidecar inside that directory and never through a link
//! (ADR 0031 section 5.3 rule 1). Off unix nothing restricts the sidecar to its
//! owner yet, so the open answers [`io::ErrorKind::Unsupported`] before any
//! file-system call.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(not(target_os = "linux"))]
use crate::off_linux::open_data_dir_sidecar;
#[cfg(target_os = "linux")]
use rustix::fs::{Mode, OFlags, open};

/// The tail of the sidecar name, appended to the database path. The reserved
/// names of a profile take it from here, so they guard the real sidecar.
pub const LOCK_SUFFIX: &str = ".lock";

/// The name of the lock sidecar inside the data directory of the node. Fixed:
/// no caller names it, and it is never removed or truncated.
const DATA_DIR_LOCK_FILE: &str = "node.lock";

/// How the lock sidecar of the data directory is opened: for writing, created
/// when missing, never through a final link and not inherited by a child
/// process (so a child never holds the lock). No truncate flag. Built with
/// `union`, not `|`.
#[cfg(target_os = "linux")]
const OPEN_DATA_DIR_LOCK_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The path of the sidecar that carries the lock of `database`: `<database>.lock`.
#[must_use]
pub fn lock_path(database: &Path) -> PathBuf {
    let mut name = OsString::from(database.as_os_str());
    name.push(LOCK_SUFFIX);
    PathBuf::from(name)
}

/// The open sidecar of one database, not locked yet.
///
/// Only [`open_lock_sidecar`] makes one; no `Clone`, `Default` or struct
/// literal.
#[must_use]
pub struct LockSidecar {
    /// The open sidecar file.
    file: File,
}

/// The held lock of one database. Dropping it closes the sidecar, and the
/// operating system releases the lock (also when the process ends).
///
/// Only [`LockSidecar::try_lock`] makes one; no `Clone`, `Default` or struct
/// literal.
#[must_use]
pub struct HeldSidecar {
    /// Kept only so the lock lives as long as the value.
    _file: File,
}

/// Why [`LockSidecar::try_lock`] took no lock.
#[derive(Debug)]
pub enum TryLockError {
    /// Another open of the sidecar, in this process or another one, holds it.
    AlreadyHeld,
    /// The system refused the lock (or has no file locks).
    Io(io::Error),
}

/// Shows no path: the path names the profile.
impl fmt::Debug for LockSidecar {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LockSidecar")
            .finish_non_exhaustive()
    }
}

/// Shows no path: the path names the profile.
impl fmt::Debug for HeldSidecar {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldSidecar")
            .finish_non_exhaustive()
    }
}

impl LockSidecar {
    /// Tries the lock once, without blocking.
    ///
    /// # Errors
    ///
    /// [`TryLockError::AlreadyHeld`] when another open holds the lock;
    /// [`TryLockError::Io`] when the system refuses it.
    pub fn try_lock(self) -> Result<HeldSidecar, TryLockError> {
        match self.file.try_lock() {
            Ok(()) => Ok(HeldSidecar { _file: self.file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(TryLockError::AlreadyHeld),
            Err(std::fs::TryLockError::Error(error)) => Err(TryLockError::Io(error)),
        }
    }
}

/// Opens the sidecar of `database` (`lock_path(database)`) for writing,
/// creating it with mode `0600` when it is not there and never truncating it.
///
/// # Errors
///
/// The open failed; [`io::ErrorKind::Unsupported`] off unix, before the open.
pub fn open_lock_sidecar(database: &Path) -> io::Result<LockSidecar> {
    open_sidecar(&lock_path(database)).map(|file| LockSidecar { file })
}

/// Opens the sidecar of the data directory `directory`
/// (`<directory>/node.lock`) for writing, creating it with mode `0600` when it
/// is not there, never truncating it and never through a final link.
///
/// # Errors
///
/// The open failed (a link named `node.lock` answers `ELOOP` and its target is
/// untouched); [`io::ErrorKind::Unsupported`] off Linux, before the open.
pub fn open_data_dir_lock(directory: &Path) -> io::Result<LockSidecar> {
    open_data_dir_sidecar(&directory.join(DATA_DIR_LOCK_FILE)).map(|file| LockSidecar { file })
}

#[cfg(target_os = "linux")]
fn open_data_dir_sidecar(path: &Path) -> io::Result<File> {
    use crate::owner_only::OWNER_ONLY_FILE_MODE;
    Ok(File::from(open(
        path,
        OPEN_DATA_DIR_LOCK_FLAGS,
        Mode::from_raw_mode(OWNER_ONLY_FILE_MODE),
    )?))
}

#[cfg(unix)]
fn open_sidecar(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    use crate::owner_only::OWNER_ONLY_FILE_MODE;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(OWNER_ONLY_FILE_MODE)
        .open(path)
}

#[cfg(not(unix))]
use crate::off_unix::open_sidecar;
