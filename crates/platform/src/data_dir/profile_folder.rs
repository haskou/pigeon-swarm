// SPDX-License-Identifier: AGPL-3.0-only
//! The folder of a profile, made, judged and held for one running program.
//!
//! [`prepare_held`] runs, in this order:
//!
//! 1. the ancestors and the folder on its descriptor, as [`super::prepare`];
//! 2. the names the two locks open, by the rule of the entries, because the
//!    open of a lock follows a link and comes before the entries are judged;
//! 3. the lock of the program, which the caller keeps;
//! 4. when the key file has a second name, the lock of the profile and the
//!    removal of the numbered temporaries that are that same file. A creation
//!    makes the key file as a link of its temporary under that lock, so while
//!    it is held no creation is between its link and its removal;
//! 5. the entries, as [`super::prepare`]: any other second name is refused.
//!
//! No lock is waited for. While another program holds the lock of the profile
//! nothing is removed, and step 5 judges the folder as it is.

use std::path::{Path, PathBuf};

use super::{DataDir, DataDirError};
use crate::profile_lock::{LockError, ProfileLock};

/// Why the folder of a profile was not prepared.
#[derive(Debug, thiserror::Error)]
pub enum HeldFolderError {
    /// The folder, an ancestor or an entry was refused.
    #[error(transparent)]
    Folder(DataDirError),
    /// The lock of the program could not be taken in the judged folder.
    #[error("the lock of the program in the folder {} cannot be taken", .folder.display())]
    Lock {
        /// The folder, as it was resolved.
        folder: PathBuf,
        /// Why the lock could not be taken.
        #[source]
        cause: LockError,
    },
}

/// Makes the folder `path` when it is missing, judges it, takes the lock
/// `<holder>.lock` in it, and clears what a stopped creation of the key file of
/// `database` left (see the module documentation). `holder` and `database` are
/// file names in the folder.
///
/// The lock says that the program runs on the folder; it does not replace the
/// lock of the profile, which is free again when this returns.
///
/// # Errors
///
/// [`HeldFolderError::Folder`] with the errors of [`super::prepare`], and with
/// [`DataDirError::Sweep`] when a leftover temporary cannot be removed;
/// [`HeldFolderError::Lock`] when the lock of the program cannot be taken.
pub fn prepare_held(
    path: &Path,
    holder: &str,
    database: &str,
) -> Result<(DataDir, ProfileLock), HeldFolderError> {
    #[cfg(unix)]
    {
        on_unix::held_as(path, holder, database, crate::place_check::effective_user())
    }
    #[cfg(not(unix))]
    {
        let _ = (holder, database);
        Err(HeldFolderError::Folder(DataDirError::Unsupported {
            path: path.to_owned(),
        }))
    }
}

#[cfg(unix)]
mod on_unix {
    use std::{
        fs,
        os::{fd::OwnedFd, unix::fs::MetadataExt as _},
        path::{Path, PathBuf},
    };

    use super::HeldFolderError;
    use crate::data_dir::unix::{
        open_judged_leaf, require_entries_of_trusted_owners, require_trusted_entry_if_there,
    };
    use crate::data_dir::{DataDir, DataDirError};
    use crate::key_files::{SiblingFile, remove_second_names_of_key_file};
    use crate::profile_lock::{ProfileLock, lock_path};

    /// The work of `prepare_held`; `user` is a parameter as in `prepare_as`.
    pub(super) fn held_as(
        path: &Path,
        holder: &str,
        database: &str,
        user: u32,
    ) -> Result<(DataDir, ProfileLock), HeldFolderError> {
        let (resolved, leaf) =
            open_judged_leaf(path, true, user).map_err(HeldFolderError::Folder)?;
        let judged = JudgedFolder {
            path,
            resolved: &resolved,
            leaf: &leaf,
            user,
        };
        let holder = resolved.join(holder);
        let database = resolved.join(database);
        judged
            .require_trusted_lock_names(&[&holder, &database])
            .map_err(HeldFolderError::Folder)?;
        let held = ProfileLock::acquire(&holder).map_err(|cause| HeldFolderError::Lock {
            folder: resolved.clone(),
            cause,
        })?;
        judged
            .clear_and_judge_entries(&database)
            .map_err(HeldFolderError::Folder)?;
        Ok((DataDir { path: resolved }, held))
    }

    /// A folder that passed the checks on its ancestors and on itself, and
    /// whose entries are not judged yet.
    struct JudgedFolder<'folder> {
        /// The folder as the caller wrote it, for the errors.
        path: &'folder Path,
        /// The folder as it was resolved.
        resolved: &'folder Path,
        /// The open folder.
        leaf: &'folder OwnedFd,
        /// The user who owns the folder.
        user: u32,
    }

    impl JudgedFolder<'_> {
        /// Judges, for each of `locked`, the file itself and its lock sidecar,
        /// where they are there: the open of a lock resolves the one and
        /// creates the other.
        fn require_trusted_lock_names(&self, locked: &[&Path]) -> Result<(), DataDirError> {
            for file in locked {
                for opened in [(*file).to_owned(), lock_path(file)] {
                    let Some(name) = opened.file_name() else {
                        continue;
                    };
                    require_trusted_entry_if_there(
                        self.path,
                        self.resolved,
                        self.leaf,
                        name,
                        self.user,
                    )?;
                }
            }
            Ok(())
        }

        /// Clears the second names of the key file of `database`, then judges
        /// every entry. The lock of the profile, when it was needed, is held
        /// until the entries are judged.
        fn clear_and_judge_entries(&self, database: &Path) -> Result<(), DataDirError> {
            let mut profile = self.lock_of_a_key_file_with_a_second_name(database);
            if let Some(lock) = &mut profile {
                remove_second_names_of_key_file(self.path, lock, self.user)?;
            }
            require_entries_of_trusted_owners(self.path, self.resolved, self.leaf, self.user)
        }

        /// The lock of the profile, taken only when its key file has a second
        /// name, so that a start on any other folder makes no file for it.
        /// `None` also when the lock is not free, or when `database` is a link
        /// and the lock is the one of a file elsewhere.
        fn lock_of_a_key_file_with_a_second_name(&self, database: &Path) -> Option<ProfileLock> {
            let mut key_file = database.as_os_str().to_owned();
            key_file.push(SiblingFile::KeyFile.suffix());
            let names = fs::symlink_metadata(PathBuf::from(key_file)).ok()?.nlink();
            if names < 2 {
                return None;
            }
            let lock = ProfileLock::acquire(database).ok()?;
            let expected = fs::canonicalize(self.resolved)
                .ok()?
                .join(database.file_name()?);
            (lock.canonical_database() == expected).then_some(lock)
        }
    }
}

#[cfg(test)]
mod tests;
