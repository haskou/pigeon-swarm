// SPDX-License-Identifier: AGPL-3.0-only
//! The entries that open an existing profile with the password alone: the seed
//! comes from the profile (`stored_seed`), and nothing is created.

use std::path::Path;

use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::PlatformFiles,
};

use crate::profile::{
    OpenMode, Profile, ProfileError, environment::DraftEnvironment, environment::Environment,
    held_lock::HeldLock, stored_seed::SeedSource,
};

impl Profile {
    /// Opens the profile whose database is `database_path` with the password
    /// alone: the seed comes from the profile, sealed under its root
    /// key, and is checked against the stored account binding before anything
    /// else of the profile is read. Nothing is created: a path without a
    /// profile is [`KeyFileError::NoProfile`].
    ///
    /// Argon2id runs for about a second and uses 256 MiB or more, so call this
    /// before the async runtime is busy, or on a blocking thread.
    ///
    /// # Errors
    /// [`ProfileError::Protection`] with `WrongPasswordOrFactor` for a wrong
    /// password or an edited sealed seed, and with
    /// `Malformed` for a sealed seed that is not a seed of the bound account;
    /// [`ProfileError::SeedNotStored`] for a profile made before the seed was
    /// kept (open it once with its seed, which seals it);
    /// [`ProfileError::ListingUnconfirmed`]
    /// for the profile of an unfinished recovery; the errors of
    /// [`Profile::open_or_create`] for the key file, the database and the lock.
    pub fn open(database_path: &Path, password: &[u8]) -> Result<Self, ProfileError> {
        Self::open_existing_in(database_path, password, &DraftEnvironment::for_open())
    }

    /// As [`Profile::open`], in `environment`: the profile is opened, and keeps
    /// every later read and write of its key files, at the Argon2id cost of
    /// `environment` ([`DraftEnvironment::with_kdf_cost`]). [`Profile::open`]
    /// is this call with [`DraftEnvironment::for_open`]; a product build has no
    /// other cost to give, and a test file passes the test cost of
    /// `pigeon-crypto`.
    ///
    /// # Errors
    /// As [`Profile::open`], and as [`Profile::open_or_create_in`] for a key
    /// file written at the test cost.
    pub fn open_existing_in(
        database_path: &Path,
        password: &[u8],
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_from(
            crate::profile::error::take_the_lock(database_path)?,
            (database_path, password),
            SeedSource::Stored,
            (None, OpenMode::OpenExisting),
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// As [`Profile::open`], handed the profile lock of `database_path` that
    /// the caller already holds, instead of taking it: the activation of a new
    /// device holds it from before it writes the profile, and the opened
    /// profile keeps it, so no other handle takes it in between (ADR 0025
    /// section 2.8.5).
    ///
    /// The unit tests of this crate call this form; the activation passes the
    /// environment of its draft to [`Profile::open_with_lock_in`].
    ///
    /// # Errors
    /// [`KeyFileError::LockOfAnotherDatabase`] (as [`ProfileError::Store`])
    /// before any file of the profile is read, when `lock` is not the lock of
    /// `database_path`; otherwise as [`Profile::open`].
    #[cfg(test)]
    pub(crate) fn open_with_lock(
        database_path: &Path,
        password: &[u8],
        lock: ProfileLock,
    ) -> Result<Self, ProfileError> {
        Self::open_with_lock_in(database_path, password, lock, &Environment::for_open())
    }

    /// As [`Profile::open_with_lock`], in `environment`: the activation of a
    /// new device opens the profile its draft wrote in the environment of the
    /// draft, so the profile keeps the Argon2id cost its key file was written
    /// at.
    ///
    /// # Errors
    /// As [`Profile::open_with_lock`].
    pub(crate) fn open_with_lock_in(
        database_path: &Path,
        password: &[u8],
        lock: ProfileLock,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        if !lock.is_lock_of(database_path) {
            return Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase).into());
        }
        Self::open_from(
            HeldLock::Held(lock),
            (database_path, password),
            SeedSource::Stored,
            (None, OpenMode::OpenExisting),
            &PlatformFiles,
            environment,
        )
    }
}
