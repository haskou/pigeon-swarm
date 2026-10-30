// SPDX-License-Identifier: AGPL-3.0-only
//! The single-open lock of a profile file (card PS-730, review SL-PS730).
//!
//! A profile keeps exactly one linking state (rule A1 of ADR 0025 section
//! 2.8.4), and that state lives in memory in the `Profile` object that opened
//! the database. A second `Profile` on the same database, in this process or in
//! another one (the desktop client and `pigeon receive` on one profile), would
//! hold a second, empty linking state, so a message meant for the temporary
//! identity of a linking in progress would reach the normal handler there. The
//! lock closes that door at the file: while one handle holds it, no other open
//! of the profile succeeds.
//!
//! The lock is an advisory whole-file lock (`flock` on unix, `LockFileEx` on
//! Windows, through [`File::try_lock`]) on the sidecar `<db>.lock`. It is taken
//! per open file description, so it refuses a second open in the same process
//! as well as one in another process. The operating system releases it when the
//! handle is dropped or the process ends, however it ends; a crash leaves the
//! sidecar file behind, which is harmless because a file without a holder is
//! not locked. The sidecar is never deleted (deleting it would let two openers
//! lock two different files of the same name) and holds no data.
//!
//! Platforms without file locks (the browser) report [`LockError::Io`]; the
//! web profile has its own storage port.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// Suffix of the sidecar file that carries the lock, appended to the database
/// path.
const LOCK_SUFFIX: &str = ".lock";

/// Why the lock of a profile file could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another handle, in this process or another one, holds the lock.
    #[error("the profile file is already open")]
    AlreadyHeld,
    /// The sidecar file could not be created, or the system has no file locks.
    #[error("the lock file of the profile could not be used: {0}")]
    Io(#[source] io::Error),
}

/// The held lock of one profile file. Dropping it releases the lock.
///
/// Holds no data; keep it as long as the profile is open, and drop it after the
/// database is closed.
#[derive(Debug)]
pub struct ProfileLock {
    /// Kept only so the lock lives as long as the handle does.
    _file: File,
}

/// The path of the sidecar that carries the lock of `database_path`.
#[must_use]
pub fn lock_path(database_path: &Path) -> PathBuf {
    let mut name = database_path.as_os_str().to_owned();
    name.push(LOCK_SUFFIX);
    PathBuf::from(name)
}

/// The canonical path of the database at `database_path`, from which the
/// sidecar of the lock is derived.
///
/// Two spellings of one database through a symlink (a linked database file, or
/// a database in a linked directory) would otherwise get two sidecars, and so
/// two locks, and a second open would slip past the single-open rule of ADR
/// 0025 section 2.8.4 (SL-PS730 r3 INFO, user decision 2026-10-30). The whole
/// path is resolved when the database is there; while it is not yet created
/// only the directory is resolved, since the file itself cannot be.
///
/// A path without a file name is refused before either probe: there is no
/// sidecar to name beside it, and the answer must not depend on what the
/// directory it names would allow.
fn canonical_database_path(database_path: &Path) -> io::Result<PathBuf> {
    let file_name = database_path.file_name().ok_or_else(|| {
        let shown = database_path.display();
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the profile path `{shown}` has no file name"),
        )
    })?;
    if database_path.exists() {
        return std::fs::canonicalize(database_path);
    }
    let parent = database_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(std::fs::canonicalize(parent)?.join(file_name))
}

impl ProfileLock {
    /// Takes the lock of the profile whose database is `database_path`,
    /// creating the sidecar `<db>.lock` when it is not there. Never blocks.
    ///
    /// The sidecar is derived from the canonical path of `database_path`, so
    /// every spelling of one database through a symlink takes the one lock.
    ///
    /// # Errors
    /// [`LockError::AlreadyHeld`] when another handle holds the lock;
    /// [`LockError::Io`] when the path of the database cannot be canonicalized
    /// or has no file name, when the sidecar cannot be created, or when the
    /// system has no file locks.
    pub fn acquire(database_path: &Path) -> Result<Self, LockError> {
        let canonical = canonical_database_path(database_path).map_err(LockError::Io)?;
        let file = open_sidecar(&lock_path(&canonical)).map_err(LockError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(LockError::AlreadyHeld),
            Err(TryLockError::Error(error)) => Err(LockError::Io(error)),
        }
    }
}

/// Opens the sidecar for writing without truncating it; owner-only on unix.
fn open_sidecar(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    restrict_to_owner(&mut options);
    options.open(path)
}

#[cfg(unix)]
fn restrict_to_owner(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn restrict_to_owner(_options: &mut OpenOptions) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn database_in(directory: &tempfile::TempDir) -> PathBuf {
        directory.path().join("profile.db")
    }

    #[test]
    fn the_lock_file_sits_beside_the_database_with_a_lock_suffix() {
        assert_eq!(
            lock_path(Path::new("/data/profile.db")),
            PathBuf::from("/data/profile.db.lock")
        );
    }

    #[test]
    fn a_second_acquire_is_refused_while_the_first_is_held() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first = ProfileLock::acquire(&database_in(&directory)).expect("first lock");
        let second = ProfileLock::acquire(&database_in(&directory));
        assert!(matches!(second, Err(LockError::AlreadyHeld)));
        drop(first);
    }

    #[test]
    fn acquire_succeeds_again_after_the_first_lock_is_dropped() {
        let directory = tempfile::tempdir().expect("tempdir");
        drop(ProfileLock::acquire(&database_in(&directory)).expect("first lock"));
        ProfileLock::acquire(&database_in(&directory)).expect("second lock after the drop");
    }

    #[test]
    fn two_database_paths_lock_independently() {
        let directory = tempfile::tempdir().expect("tempdir");
        let _one = ProfileLock::acquire(&directory.path().join("one.db")).expect("one");
        ProfileLock::acquire(&directory.path().join("two.db")).expect("two");
    }

    #[cfg(unix)]
    #[test]
    fn a_database_path_through_a_symlinked_file_shares_the_lock() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().expect("tempdir");
        let database = database_in(&directory);
        std::fs::write(&database, b"").expect("database file");
        symlink("profile.db", directory.path().join("link.db")).expect("symlink");

        let _first = ProfileLock::acquire(&database).expect("lock of the database");

        let second = ProfileLock::acquire(&directory.path().join("link.db"));
        assert!(matches!(second, Err(LockError::AlreadyHeld)));
    }

    #[cfg(unix)]
    #[test]
    fn a_database_path_through_a_symlinked_directory_shares_the_lock() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("real");
        std::fs::create_dir(&real).expect("real directory");
        symlink("real", directory.path().join("alias")).expect("symlink to the directory");

        // The database is not created yet: the directory alone carries the
        // canonicalization here.
        let _first = ProfileLock::acquire(&real.join("profile.db")).expect("lock of the database");

        let second = ProfileLock::acquire(&directory.path().join("alias").join("profile.db"));
        assert!(matches!(second, Err(LockError::AlreadyHeld)));
    }

    #[test]
    fn a_database_path_without_a_file_name_is_refused() {
        // `/` exists, but there is no file to put the sidecar beside; the
        // refusal is ours and not whatever the root directory would answer.
        assert!(matches!(
            ProfileLock::acquire(Path::new("/")),
            Err(LockError::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[test]
    fn a_missing_directory_is_an_io_error_not_a_held_lock() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("missing").join("profile.db");
        assert!(matches!(ProfileLock::acquire(&path), Err(LockError::Io(_))));
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let _lock = ProfileLock::acquire(&database_in(&directory)).expect("lock");
        let mode = std::fs::metadata(lock_path(&database_in(&directory)))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
