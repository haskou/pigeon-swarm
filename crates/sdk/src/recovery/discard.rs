// SPDX-License-Identifier: AGPL-3.0-only
//! Removing a profile that a recovery made and then could not use, when the node
//! never stored a `DeviceList` that names it.

use std::{ffi::OsString, io, path::Path};

use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use crate::profile::Profile;

/// The files `SQLite` may leave next to a database, by suffix.
const DATABASE_SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Closes `profile` and removes everything it made at `database_path`: the
/// database, its `SQLite` sidecars and the key file (a password-only profile
/// has no locator file).
///
/// Only for a profile that no record from it ever reached a node: the keys in
/// it signed nothing that was published, so removing it strands nothing. A
/// failure to remove a file is logged and not returned, because the error the
/// caller reports is the one that ended the recovery; the leftover makes the
/// next recovery on this path fail with `AlreadyExists` instead of reuse it.
pub(super) fn discard_new_profile(profile: Profile, database_path: &Path) {
    drop(profile);
    discard_files(database_path, &PlatformFiles);
}

/// Removes the files of the profile at `database_path` through `files`, the
/// store's file-system port (a missing file is not a failure there).
fn discard_files(database_path: &Path, files: &dyn FileSystem) {
    for failure in remove_files(database_path, files) {
        tracing::warn!(
            error = %failure,
            "a file of a profile that was discarded could not be removed"
        );
    }
}

/// Removes every file of the profile at `database_path` through `files` and
/// returns the failures, in order. The key file goes last, and only when every
/// other file went: while it is there the profile can still be opened, so a
/// removal that stops half way never leaves a database that nothing can
/// unlock next to a path that looks free (review SL-PS804 L3).
///
/// # Errors
/// The first failure to remove a file or to place the key file; every other
/// database file was still tried, and the key file is kept after any failure.
pub(crate) fn remove_profile_files(
    database_path: &Path,
    files: &dyn FileSystem,
) -> Result<(), io::ErrorKind> {
    match remove_files(database_path, files).first() {
        Some(failure) => Err(failure.kind()),
        None => Ok(()),
    }
}

fn remove_files(database_path: &Path, files: &dyn FileSystem) -> Vec<io::Error> {
    let Ok(key_files) = KeyFiles::new(database_path, files) else {
        return vec![io::Error::from(io::ErrorKind::InvalidInput)];
    };
    let mut database_files = vec![database_path.to_path_buf()];
    for suffix in DATABASE_SIDECARS {
        let mut name: OsString = database_path.as_os_str().to_owned();
        name.push(suffix);
        database_files.push(name.into());
    }
    let mut failures: Vec<io::Error> = database_files
        .iter()
        .filter_map(|path| files.remove(path).err())
        .collect();
    if failures.is_empty()
        && let Err(failure) = files.remove(&key_files.key_file_path())
    {
        failures.push(failure);
    }
    failures
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, io, path::PathBuf};

    use pigeon_platform::key_files::ReadError;

    use super::*;

    /// A file system that records what was asked to be removed and fails the
    /// removal of the paths that end in `fails`.
    struct RecordingFiles {
        removed: RefCell<Vec<PathBuf>>,
        fails: &'static str,
    }

    impl FileSystem for RecordingFiles {
        fn read_bounded(&self, _: &Path, _: usize) -> Result<Vec<u8>, ReadError> {
            Err(ReadError::NotFound)
        }

        fn write_atomically(&self, _: &Path, _: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn create_new_atomically(&self, _: &Path, _: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn remove(&self, path: &Path) -> io::Result<()> {
            self.removed.borrow_mut().push(path.to_path_buf());
            if path.to_string_lossy().ends_with(self.fails) {
                return Err(io::Error::other("refused by the test"));
            }
            Ok(())
        }

        fn is_owner_only(&self, _: &Path) -> io::Result<bool> {
            Ok(true)
        }

        fn restrict_to_owner(&self, _: &Path) -> io::Result<()> {
            Ok(())
        }
    }

    fn removed_through(fails: &'static str) -> Vec<String> {
        let files = RecordingFiles {
            removed: RefCell::new(Vec::new()),
            fails,
        };
        discard_files(Path::new("/profiles/recovered.db"), &files);
        files
            .removed
            .into_inner()
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn the_discard_removes_the_database_the_key_file_and_the_sidecars_through_the_port() {
        let removed = removed_through("nothing fails");

        assert_eq!(removed.len(), 2 + DATABASE_SIDECARS.len());
        assert!(removed.contains(&"/profiles/recovered.db".to_owned()));
        assert!(removed.contains(&"/profiles/recovered.db.rootkey".to_owned()));
        for suffix in DATABASE_SIDECARS {
            assert!(removed.contains(&format!("/profiles/recovered.db{suffix}")));
        }
    }

    #[test]
    fn the_key_file_is_removed_after_the_database_and_the_sidecars() {
        let removed = removed_through("nothing fails");

        assert_eq!(
            removed.last().map(String::as_str),
            Some("/profiles/recovered.db.rootkey")
        );
    }

    #[test]
    fn a_database_file_that_cannot_be_removed_does_not_stop_the_removal_of_the_other_database_files()
     {
        let removed = removed_through(".db-wal");

        assert_eq!(removed.len(), 1 + DATABASE_SIDECARS.len());
        assert!(removed.contains(&"/profiles/recovered.db".to_owned()));
        assert!(removed.contains(&"/profiles/recovered.db-journal".to_owned()));
    }

    #[test]
    fn a_failed_database_removal_keeps_the_key_file() {
        let removed = removed_through("recovered.db");

        assert!(!removed.contains(&"/profiles/recovered.db.rootkey".to_owned()));
    }

    #[test]
    fn the_profile_removal_reports_the_database_failure_and_keeps_the_key_file() {
        let files = RecordingFiles {
            removed: RefCell::new(Vec::new()),
            fails: "recovered.db",
        };

        let outcome = remove_profile_files(Path::new("/profiles/recovered.db"), &files);

        assert_eq!(outcome, Err(io::ErrorKind::Other));
        assert!(
            !files
                .removed
                .into_inner()
                .iter()
                .any(|path| path.to_string_lossy().ends_with(".rootkey"))
        );
    }
}
