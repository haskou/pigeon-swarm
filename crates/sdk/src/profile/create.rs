// SPDX-License-Identifier: AGPL-3.0-only
//! Creating the key file and the database of a new profile (spec section 3.3,
//! ADR 0002, ADR 0008): the first half of [`Profile::open_or_create`](super::Profile).
//! The key file is written at the tier of the first-run selection
//! (`key_protection`, card PS-959): T1 through the attempt list and the OS
//! credential store when it answers, else T2.

use std::path::Path;

use pigeon_crypto::{device::DeviceId, local_protection::RootKey, password::Password, seed::Seed};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    database::Database,
    error::StoreError,
    key_files::{KeyFiles, PlatformFiles},
};

use super::{
    Environment, OpenMode, Profile, ProfileError, device_id,
    key_protection::{FirstRunChoice, write_new_key_files},
};

/// Creates a new profile: key file first, then the database it opens, which
/// holds the device id from its first moment (`device_id::create_database`).
/// The key file is T1 or T2 by the selection and the first-run choice of
/// `environment` (ADR 0008 section 2.3 rule 3).
/// `lock` is the profile lock the caller holds for `database_path`: the key
/// file is created (card PS-865, finding E4) and the staging database removed
/// and renamed (card PS-866) under it.
pub(super) fn create(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    typed: &str,
    seed: &Seed,
    (requested, by_recovery): (Option<DeviceId>, bool),
    database_path: &Path,
    environment: &Environment,
) -> Result<(RootKey, Database), ProfileError> {
    // A database file without a key file cannot be opened by anyone: refuse
    // before anything is written, instead of stranding a new key file.
    if database_path.exists() {
        return Err(StoreError::DatabaseFile.into());
    }
    let password = Password::for_set(typed)?;
    // The first bus call comes only now, after the two refusals that need no
    // store (holder SL-HOLD-PS959-r2 H6). Of two callers that both saw no
    // profile, the one that loses gets `AlreadyExists` and writes nothing.
    let (root_key, database_key) = write_new_key_files(files, lock, &password, seed, environment)?;
    let database = device_id::create_database_as(
        database_path,
        &database_key,
        (requested, by_recovery),
        (&root_key, seed),
        (files, lock),
    )?;
    Ok((root_key, database))
}

impl Profile {
    /// As [`Profile::open_or_create`], with the caller's first-run choice for a
    /// new profile (ADR 0008 section 2.3 rule 3): with
    /// [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`], a T1 set-up that the
    /// OS credential store cannot serve now, and that wrote nothing but the
    /// record of its attempt, creates a T2 profile instead. An existing profile
    /// opens as with [`Profile::open_or_create`]: the choice is not read.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`]; with [`FirstRunChoice::FollowSelection`]
    /// also [`ProfileError::KeyStoreSetUp`] and [`ProfileError::Protection`]
    /// with a temporary factor error ([`ProfileError::key_store_class`]).
    pub fn open_or_create_with_choice(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        choice: FirstRunChoice,
    ) -> Result<Self, ProfileError> {
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_or_create_with_seed_and_choice(database_path, password, &seed, choice)
    }

    /// As [`Profile::open_or_create_with_choice`], for a seed that is already
    /// parsed.
    pub(crate) fn open_or_create_with_seed_and_choice(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        choice: FirstRunChoice,
    ) -> Result<Self, ProfileError> {
        Self::open_in(
            database_path,
            password,
            seed,
            &PlatformFiles,
            &Environment::for_open().with_first_run_choice(choice),
        )
    }

    /// The profile of a recovering device at `database_path` with `device_id`
    /// (as `Profile::create_with_seed_as_device`), with the caller's first-run
    /// choice.
    ///
    /// # Errors
    /// As [`Profile::open_or_create_with_choice`] for a new profile, and
    /// [`ProfileError::AlreadyExists`].
    pub(crate) fn create_as_device_with_choice(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        device_id: DeviceId,
        choice: FirstRunChoice,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (Some(device_id), OpenMode::CreateNew),
            &PlatformFiles,
            &Environment::for_open().with_first_run_choice(choice),
        )
    }
}
