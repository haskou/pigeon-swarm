// SPDX-License-Identifier: AGPL-3.0-only
//! The mark of a question to the security chip that has no answer yet,
//! `<db>.chip-asked` (ADR 0008 section 2.10): an empty file and no secret.
//!
//! The system library can end the program while it loads a stored key file. The
//! mark is then still there at the next start, so the caller can answer without
//! the chip once. The rule of when it is set, taken and removed is one function
//! of `pigeon-key-protection`; this module holds the three file operations, each
//! under the profile lock.

use pigeon_platform::key_files::{ReadError, SiblingFile};
use pigeon_platform::profile_lock::ProfileLock;

use super::KeyFiles;
use crate::error::StoreError;

impl KeyFiles<'_> {
    /// Whether a mark was there; it is then removed.
    ///
    /// # Errors
    ///
    /// `LockOfAnotherDatabase` before any file operation; [`StoreError::Io`] when
    /// the mark cannot be looked at or removed.
    pub fn take_the_chip_mark(&self, lock: &mut ProfileLock) -> Result<bool, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        let there = match self
            .files
            .read_bounded(&self.sibling(SiblingFile::ChipAsked), 0)
        {
            Ok(_) | Err(ReadError::TooLarge) => true,
            Err(ReadError::NotFound) => false,
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        if there {
            self.remove_the_chip_mark(lock)?;
        }
        Ok(there)
    }

    /// Writes the mark, durable before it returns.
    ///
    /// # Errors
    ///
    /// `LockOfAnotherDatabase` before any file operation; [`StoreError::Io`].
    pub fn set_the_chip_mark(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.files
            .write_atomically(lock.sibling_target(SiblingFile::ChipAsked), &[])?;
        Ok(())
    }

    /// Removes the mark; a missing one is no failure.
    ///
    /// # Errors
    ///
    /// `LockOfAnotherDatabase` before any file operation; [`StoreError::Io`].
    pub fn remove_the_chip_mark(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.files
            .remove(lock.sibling_target(SiblingFile::ChipAsked))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use pigeon_platform::profile_lock::ProfileLock;
    use pigeon_test_support::files;

    use super::StoreError;
    use crate::{
        error::KeyFileError,
        key_files::{KeyFiles, PlatformFiles},
    };

    const NO_FILE: [String; 0] = [];

    fn mark_of(database: &Path) -> PathBuf {
        let mut name = database.as_os_str().to_owned();
        name.push(".chip-asked");
        PathBuf::from(name)
    }

    fn names_in(directory: &Path) -> Vec<String> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !name.contains(".lock"))
            .collect()
    }

    /// The mark is an empty file, taken once, and the taking leaves nothing.
    #[test]
    fn a_mark_is_an_empty_file_that_is_taken_once() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let key_files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        assert_eq!(key_files.take_the_chip_mark(&mut lock), Ok(false));

        key_files.set_the_chip_mark(&mut lock).unwrap();
        assert_eq!(std::fs::read(mark_of(&database)).unwrap(), b"");
        assert_eq!(names_in(directory.path()), ["profile.db.chip-asked"]);

        assert_eq!(key_files.take_the_chip_mark(&mut lock), Ok(true));
        assert_eq!(names_in(directory.path()), NO_FILE);
        assert_eq!(key_files.take_the_chip_mark(&mut lock), Ok(false));
    }

    /// Bytes in the file change nothing: only that it is there counts.
    #[test]
    fn a_mark_with_bytes_in_it_is_a_mark() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let key_files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        files::write(mark_of(&database), b"any bytes").unwrap();

        assert_eq!(key_files.take_the_chip_mark(&mut lock), Ok(true));

        assert_eq!(names_in(directory.path()), NO_FILE);
    }

    #[test]
    fn a_removal_takes_the_mark_away_and_a_missing_one_is_no_failure() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let key_files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        key_files.set_the_chip_mark(&mut lock).unwrap();

        for time in ["there", "missing"] {
            assert_eq!(key_files.remove_the_chip_mark(&mut lock), Ok(()), "{time}");
            assert_eq!(names_in(directory.path()), NO_FILE, "{time}");
        }
    }

    /// What cannot be read or removed is an error, never "no mark".
    #[test]
    fn a_folder_at_the_name_of_the_mark_is_an_error_of_each_operation() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let key_files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        files::create_dir(mark_of(&database)).unwrap();

        let taken = key_files.take_the_chip_mark(&mut lock);
        let set = key_files.set_the_chip_mark(&mut lock);
        let removed = key_files.remove_the_chip_mark(&mut lock);

        assert!(matches!(taken, Err(StoreError::Io(_))), "{taken:?}");
        assert!(matches!(set, Err(StoreError::Io(_))), "{set:?}");
        assert!(matches!(removed, Err(StoreError::Io(_))), "{removed:?}");
    }

    #[test]
    fn the_lock_of_another_database_is_refused_with_no_file_changed() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let key_files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let mut another = ProfileLock::acquire(&directory.path().join("another.db")).unwrap();
        files::write(mark_of(&database), b"").unwrap();
        let refused = StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase);

        assert_eq!(key_files.take_the_chip_mark(&mut another), Err(refused));
        assert_eq!(key_files.set_the_chip_mark(&mut another), Err(refused));
        assert_eq!(key_files.remove_the_chip_mark(&mut another), Err(refused));

        assert_eq!(names_in(directory.path()), ["profile.db.chip-asked"]);
    }
}
