// SPDX-License-Identifier: AGPL-3.0-only
//! Removing a profile that is not open (ADR 0008 section 2.3 rule 7 (d) and
//! section 2.10, *Removal of a closed profile*).
//!
//! A profile whose password is forgotten or whose device key is lost cannot be
//! opened, so it cannot be removed through its handle. [`Profile::remove_in`]
//! takes the lock instead and asks for no password: whoever can call it can
//! delete the files by hand. What it removes, and in which order, is
//! `KeyFiles::remove_profile`, as for an open profile ([`super::removal`]); this
//! module only decides whether a profile is there and settles the attempt list
//! first, since no unlock of this profile will do it.
//!
//! The key file is the commit of a removal. A removal that stopped before it
//! leaves the key file, one that stopped after it leaves a locator or the
//! attempt list with no key file and no database: both are taken up again.

use std::{fs, io, path::Path};

use pigeon_key_protection::clean_up::{clean_up_under_lock, clear_incomplete_creation};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, IncompleteCreation, KeyFiles, PlatformFiles, ProfileRemoved},
};

use super::{
    Profile, ProfileError,
    environment::{Environment, ProfileEnvironment},
    error::take_the_lock,
    removal::remove_under,
};

/// What is at a path that a removal may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removable {
    /// The key file of a profile, with its database or without it (a removal
    /// that stopped before its commit, or a database that was moved away).
    Profile,
    /// No key file and no database, but a locator, the attempt list or a temporary
    /// of a key file: a removal that stopped after its commit, or a creation that
    /// wrote no key file.
    Remains,
}

impl Profile {
    /// Removes the profile at `database_path`, which must not be open: its
    /// database, the side files of the database, its key file, its locators and
    /// its item in the key store. Nothing else in the folder is touched, and the
    /// empty lock file `<db>.lock` stays. No password is asked and nothing can be
    /// undone: the caller asks the user first.
    ///
    /// A key file with no database is removed too: a removal that stopped looks
    /// the same as a database that was moved away. A database that was moved or
    /// copied without its key file, its locators and its key-store item can never
    /// be opened after this call. A caller that finds no database file says so when
    /// it asks.
    ///
    /// It does not ask what the profile is: a published account goes like any
    /// other. A caller that holds the profile open must not close it to call this:
    /// the lock is free in between, so what the caller read of the profile may no
    /// longer hold.
    ///
    /// The path is looked at twice. The look before the lock only refuses a path
    /// without a profile, so that it gets no lock file; what is removed is decided
    /// by the second look, under the lock that is then held to the last removal.
    ///
    /// A copy of the folder names the same item of the key store. When that item
    /// was the second factor of the profile, the copy does not open after this
    /// call, even with the right password.
    ///
    /// A call that failed or was stopped can be made again. A link in the folder
    /// is removed as a link, never the file it names.
    ///
    /// # Errors
    /// With nothing removed: `ProfileError::AlreadyOpen` while a handle or
    /// another process has the profile open; `ProfileError::Store` with `NoProfile`
    /// for a path without a profile (a database file without a key file is none)
    /// and with `InvalidPath` for a path that is a link or no file name;
    /// `ProfileError::IncompleteCreation` for a creation that did not finish, which
    /// the next creation clears.
    ///
    /// `ProfileError::Store` with `KeyStoreNotReady` while the key store cannot
    /// answer or an unfinished set-up at this path keeps its item: the profile is
    /// untouched, or, when an earlier call already removed its files, only its
    /// key-store item may still be there; call again.
    ///
    /// `ProfileError::Store` with `AttemptListMalformed` for a damaged attempt
    /// list, and, while an attempt list exists, the error of a damaged key file or
    /// of an unusable locator of the key-store item: the profile is untouched, or,
    /// when an earlier call already removed its files, only leftovers of it are
    /// there. Such a profile goes only by hand.
    ///
    /// `ProfileError::Store` with `Io` when a file cannot go: the key file is then
    /// kept, so the call can be made again.
    pub fn remove_in(
        database_path: &Path,
        environment: &ProfileEnvironment,
    ) -> Result<ProfileRemoved, ProfileError> {
        remove_closed(database_path, environment.environment(), &PlatformFiles)
    }
}

/// [`Profile::remove_in`] through `files`, so a test can stop it at a file.
pub(super) fn remove_closed(
    database_path: &Path,
    environment: &Environment,
    files: &dyn FileSystem,
) -> Result<ProfileRemoved, ProfileError> {
    refuse_a_link(database_path)?;
    let key_files = KeyFiles::with_kdf_cost(database_path, files, environment.kdf_cost())?;
    // Read before the lock too, so a path without a profile gets no lock file.
    find_removable(&key_files)?;
    let mut lock = take_the_lock(database_path)?.into_profile_lock()?;
    let ports = environment.ports();
    match find_removable(&key_files)? {
        // Drops what earlier set-ups left on the attempt list; an entry it cannot
        // settle makes the removal refuse with nothing removed.
        Removable::Profile => clean_up_under_lock(&key_files, &mut lock, &ports),
        // Lists the name in a T1 locator, then removes the listed items.
        Removable::Remains => {
            clear_incomplete_creation(&key_files, &mut lock, &ports).map_err(StoreError::from)?;
        }
    }
    remove_under(
        lock,
        database_path,
        environment.kdf_cost(),
        files,
        ports.os_keychain,
    )
}

/// Refuses a database path that is itself a link: the files that would go are
/// those beside the file it names, in a folder the caller did not name.
fn refuse_a_link(database_path: &Path) -> Result<(), ProfileError> {
    match fs::symlink_metadata(database_path) {
        Ok(metadata) if metadata.is_symlink() => {
            Err(StoreError::KeyFile(KeyFileError::InvalidPath).into())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StoreError::from(error).into()),
    }
}

/// What a removal may take at the path of `key_files`. Reads only.
///
/// # Errors
/// `IncompleteCreation`; `Store` with `NoProfile`, or with `Io` for a name that
/// cannot be read, never taken for an absence.
fn find_removable(key_files: &KeyFiles<'_>) -> Result<Removable, ProfileError> {
    let no_profile = || ProfileError::from(StoreError::KeyFile(KeyFileError::NoProfile));
    match key_files.find_incomplete_creation() {
        Ok(IncompleteCreation::KeyFileBesideItsStaging) => Err(ProfileError::IncompleteCreation),
        Ok(IncompleteCreation::WithoutKeyFile) => {
            if key_files.removal_remains()? {
                Ok(Removable::Remains)
            } else {
                Err(no_profile())
            }
        }
        Err(StoreError::KeyFile(KeyFileError::KeyFileWithoutDatabase)) => Ok(Removable::Profile),
        // A database file: a profile only beside a key file, damaged or not.
        Err(StoreError::StorageMissingOrPresent) => match key_files.read_for_unlock() {
            Err(error @ (StoreError::KeyFile(KeyFileError::NoProfile) | StoreError::Io(_))) => {
                Err(error.into())
            }
            Ok(_) | Err(_) => Ok(Removable::Profile),
        },
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The caller reads the same path again, so only a direct call shows that this
    /// check fails by itself.
    #[test]
    fn a_path_that_cannot_be_read_is_refused_and_a_missing_one_is_not() {
        let folder = tempfile::tempdir().expect("tempdir");
        let file = folder.path().join("a-file");
        pigeon_test_support::files::write(&file, b"").expect("plant");

        assert!(matches!(
            refuse_a_link(&file.join("profile.db")),
            Err(ProfileError::Store(_))
        ));
        refuse_a_link(&folder.path().join("missing.db")).expect("nothing is there");
    }
}
