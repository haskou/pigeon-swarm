// SPDX-License-Identifier: AGPL-3.0-only
//! Removing a profile that a recovery made and then could not use, when the node
//! never stored a `DeviceList` that names it.

use std::{ffi::OsString, path::Path};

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
    let Ok(key_files) = KeyFiles::new(database_path, files) else {
        return;
    };
    // The key file goes last: while it is there the profile can still be
    // opened, so a removal that stops half way never leaves a database that
    // nothing can unlock next to a path that looks free.
    let mut leftovers = vec![database_path.to_path_buf()];
    for suffix in DATABASE_SIDECARS {
        let mut name: OsString = database_path.as_os_str().to_owned();
        name.push(suffix);
        leftovers.push(name.into());
    }
    leftovers.push(key_files.key_file_path());
    for path in leftovers {
        if let Err(error) = files.remove(&path) {
            tracing::warn!(
                %error,
                "a file of a profile that was discarded could not be removed"
            );
        }
    }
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
    fn a_file_that_cannot_be_removed_does_not_stop_the_removal_of_the_others() {
        let removed = removed_through(".db");

        assert_eq!(removed.len(), 2 + DATABASE_SIDECARS.len());
    }
}
