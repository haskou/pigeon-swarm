// SPDX-License-Identifier: AGPL-3.0-only
//! The entries that open an existing profile with the password alone: the seed
//! comes from the profile (`stored_seed`), and nothing is created.

use std::path::Path;

use pigeon_key_protection::held_lock::HeldLock;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::PlatformFiles,
};

use crate::profile::{
    OpenMode, OpenRequest, Profile, ProfileError, TryAnyway, environment::Environment,
    environment::ProfileEnvironment, stored_seed::SeedSource,
};

impl Profile {
    /// Opens the profile at `database_path` with the password alone, in
    /// `environment`: the sealed seed is checked against the account binding
    /// before anything else is read. Nothing is created
    /// (`KeyFileError::NoProfile`). Blocking: Argon2id takes about a second and
    /// 256 MiB.
    ///
    /// The refusal of an unlock is read with [`ProfileError::unlock_refusal`];
    /// a refusal for memory gives the token of
    /// [`Profile::open_existing_anyway_in`] ([`ProfileError::try_anyway`]).
    ///
    /// # Errors
    /// `Protection`, `RecordMissing`, `ListingUnconfirmed`, `Store`,
    /// `AlreadyOpen`.
    pub fn open_existing_in(
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_stored(database_path, password, environment, OpenMode::OpenExisting)
    }

    /// As [`Profile::open_existing_in`], after the user chose Try anyway on
    /// its refusal for memory: `try_anyway` is spent, and the root-key
    /// derivation of this one open ignores the memory reading (ADR 0002
    /// section 2.4.1 rules a to d). The raise of this open and every later
    /// open check it.
    ///
    /// # Errors
    /// As [`Profile::open_existing_in`]; a refusal for memory does not come
    /// back from the check, only `AllocFailed` from the allocation.
    pub fn open_existing_anyway_in(
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
        try_anyway: TryAnyway,
    ) -> Result<Self, ProfileError> {
        Self::open_stored(database_path, password, environment, try_anyway.spend())
    }

    /// The open of an existing profile with the password alone, in `mode`.
    fn open_stored(
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
        mode: OpenMode,
    ) -> Result<Self, ProfileError> {
        Self::open_from(
            crate::profile::error::take_the_lock(database_path)?,
            database_path,
            password,
            SeedSource::Stored,
            OpenRequest {
                device_id: None,
                mode,
            },
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// As [`Profile::open_existing_in`], handed the profile lock of
    /// `database_path` the caller already holds: the activation of a new device
    /// holds it from before it writes the profile, so no other handle takes it
    /// in between (ADR 0025 section 2.8.5). Errors: `LockOfAnotherDatabase`
    /// before any file is read, else as there.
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
            Box::new(HeldLock::held(lock)),
            database_path,
            password,
            SeedSource::Stored,
            OpenRequest {
                device_id: None,
                mode: OpenMode::OpenExisting,
            },
            &PlatformFiles,
            environment,
        )
    }
}
