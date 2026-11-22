// SPDX-License-Identifier: AGPL-3.0-only
//! The id of the device a profile holds (spec section 3.2; ADR 0025 A9).
//!
//! The first device of an account is device 1. A device that is added later
//! takes the lowest free id of the account's verified `DeviceList`
//! ([`pigeon_core::device_id::lowest_free_device_id`]) **once**, when its
//! profile is created, and the profile keeps it: one record, `device.id.v1`,
//! one byte in `1..=127`. The bundle, the private prekeys and every first
//! message of the device are bound to it, so it is never recomputed and never
//! changes.
//!
//! A profile that predates the record holds device 1, the only id there was.

use std::path::Path;

use pigeon_core::account::FIRST_DEVICE_ID;
use pigeon_crypto::local_protection::RootKey;
#[cfg(test)]
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::{device::DeviceId, seed::Seed};
#[cfg(test)]
use pigeon_platform::profile_lock::ProfileLock;
#[cfg(test)]
use pigeon_store::key_files::KeyFiles;
use pigeon_store::{database::Database, error::StoreError, key_files::PlatformFiles};

use crate::profile::{
    OpenMode, Profile, ProfileError, devices::recovery_mark, environment::DraftEnvironment,
    stored_seed,
};

/// The name of the record in the database. The new device's draft writes the
/// same record when it activates (`new_device_draft`).
pub(crate) const RECORD_NAME: &str = "device.id.v1";

impl Profile {
    /// As [`Profile::open_or_create`], for a device that is not necessarily the
    /// first of its account: a profile made by this call keeps `device_id`, and
    /// an existing one must hold that id already. The caller chooses `device_id`
    /// once, as the lowest free id of the account's verified `DeviceList`
    /// ([`pigeon_core::device_id::lowest_free_device_id`], ADR 0025 A9).
    ///
    /// # Errors
    /// As [`Profile::open_or_create`], and [`ProfileError::DeviceIdMismatch`]
    /// when the profile holds another id.
    pub fn open_or_create_as_device(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        device_id: DeviceId,
    ) -> Result<Self, ProfileError> {
        Self::open_or_create_as_device_in(
            database_path,
            password,
            seed_bytes,
            device_id,
            &DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create_as_device`], in `environment` (as
    /// [`Profile::open_or_create_in`]): the profile keeps the Argon2id cost of
    /// `environment` for every read and write of its key files.
    ///
    /// # Errors
    /// As [`Profile::open_or_create_as_device`], and as
    /// [`Profile::open_or_create_in`] for a key file written at the test cost.
    pub fn open_or_create_as_device_in(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        device_id: DeviceId,
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (spec section 3.4.3): the open entry for a device id parses the seed its caller passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_in_as(
            database_path,
            password,
            &seed,
            (Some(device_id), OpenMode::OpenOrCreate),
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// Creates the profile of a recovering device at `database_path` with
    /// `device_id`, for a seed that is already parsed (recovery from the seed
    /// holds it as a `Seed` from the first moment, `crate::recovery`), in
    /// `environment`: the environment the recovery was begun in, whose
    /// Argon2id cost and first-run choice the profile takes.
    ///
    /// A path that holds a profile is refused with [`ProfileError::AlreadyExists`]
    /// and the profile there is not opened, so of two callers that race on one
    /// path only one ends up holding the profile it made (the key file is
    /// created exclusively), and the other never gets a handle it could
    /// remove.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`] for a new profile, and
    /// [`ProfileError::AlreadyExists`].
    pub(crate) fn create_with_seed_as_device(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        device_id: DeviceId,
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (Some(device_id), OpenMode::CreateNew),
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// Opens the profile of an interrupted recovery at `database_path`, which
    /// must be there, also when its listing is unconfirmed (nothing is created
    /// when the path holds none, [`KeyFileError::NoProfile`](pigeon_store::error::KeyFileError::NoProfile)): the profile of a
    /// recovery that kept it after a
    /// `DeviceList` may have reached a node (`own_records::listing`). Only the
    /// recovery that made the profile calls it, to finish it, give it up or
    /// resume it, in the environment the recovery was begun in.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`] for an existing profile, and
    /// [`ProfileError::Store`] with `NoProfile` when there is none.
    pub(crate) fn open_unconfirmed_with_seed(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (None, OpenMode::OpenUnconfirmed),
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// The id of this device in its account: 1 for the first device, otherwise
    /// the lowest free id it took when the profile was made (ADR 0025 A9).
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The account of `seed_bytes` (64 characters of `[0-9a-z]`) as this
    /// device: the device id and the registration id of the profile, so every
    /// bundle, session and first message of the account carries them. The seed
    /// must be the one of the account the profile is bound to (a caller seed
    /// never stands in for the stored one); `Profile::stored_account` needs no
    /// seed at all. Only the unit tests of this crate use it: a dependent gets
    /// [`Profile::device_account`], which holds no key out to the caller.
    ///
    /// # Errors
    /// [`crate::error::SdkError::Core`] unless the seed is canonical;
    /// [`crate::error::SdkError::Store`] with
    /// `AccountMismatch` for the seed of another account. No error holds a seed
    /// byte.
    #[cfg(test)]
    pub(crate) fn account(
        &self,
        seed_bytes: &[u8],
    ) -> Result<pigeon_core::account::Account, crate::error::SdkError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (test-only accessor): parses the seed bytes a test passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)
            .map_err(pigeon_core::error::CoreError::InvalidSeed)?;
        stored_seed::check_bound_to(&self.database, &seed)?;
        Ok(pigeon_core::account::Account::for_device(
            seed,
            self.device_id,
            self.device.registration_id(),
        ))
    }
}

/// The id of the first device of an account.
fn first() -> Result<DeviceId, ProfileError> {
    DeviceId::new(FIRST_DEVICE_ID).map_err(ProfileError::Crypto)
}

/// The id a new profile takes: `requested`, or the first id when it names none.
///
/// # Errors
/// [`ProfileError::Crypto`] only if the first id were out of range.
pub(in crate::profile) fn of_a_new_profile(
    requested: Option<DeviceId>,
) -> Result<DeviceId, ProfileError> {
    requested.map_or_else(first, Ok)
}

/// Reads the stored id, or `None` when the profile has no record.
fn stored(database: &Database) -> Result<Option<DeviceId>, ProfileError> {
    let Some(record) = database.get(RECORD_NAME)? else {
        return Ok(None);
    };
    let [id] = record.as_slice() else {
        return Err(ProfileError::DeviceIdMalformed);
    };
    DeviceId::new(*id)
        .map(Some)
        .map_err(|_| ProfileError::DeviceIdMalformed)
}

/// Fixes the device id of an **existing** profile: the id it holds, which
/// `requested` must equal when it names one.
///
/// A new profile gets its record from [`create_database`], so a profile without
/// the record is one that predates it and holds the first id; the record is
/// then written, so it is fixed from now on. Asking for another id than the
/// held one is an error, so a seed is never opened as a device that its profile
/// never was.
///
/// # Errors
/// [`ProfileError::DeviceIdMismatch`] when `requested` differs from the id the
/// profile holds; [`ProfileError::DeviceIdMalformed`] for a stored record that
/// is not one id; [`ProfileError::Store`] for the database.
pub(in crate::profile) fn bind_or_check(
    database: &Database,
    requested: Option<DeviceId>,
) -> Result<DeviceId, ProfileError> {
    // Two handles that race on a legacy profile still end with one id: the
    // first insert wins.
    database.put_if_absent(RECORD_NAME, &[first()?.get()])?;
    let held = stored(database)?.ok_or(ProfileError::DeviceIdMalformed)?;
    match requested {
        Some(requested) if requested != held => Err(ProfileError::DeviceIdMismatch),
        _ => Ok(held),
    }
}

/// Creates a database file **with its device id, its account binding and its
/// sealed seed already in it**, as a new profile's creation builds it, but with
/// no key file beside it: the scene of the tests of the records and the rename.
/// The file is built under the staging name, the records are written
/// ([`write_records`]), and only then is the file renamed (atomically) to
/// `path`. A stale staging file from an earlier crash is replaced. The staging
/// database is created, removed and renamed only through the store, under the
/// profile lock of `path`, which names it `SiblingFile::Staging`.
///
/// # Errors
/// [`ProfileError::Store`] for the database, the record or the rename; the
/// staging file is removed again on failure.
#[cfg(test)]
pub(in crate::profile) fn create_database(
    path: &Path,
    key: &DatabaseKey,
    requested: Option<DeviceId>,
    account: (&RootKey, &Seed),
) -> Result<Database, ProfileError> {
    let crate::profile::held_lock::HeldLock::Held(mut lock) =
        crate::profile::error::take_the_lock(path)?
    else {
        return Err(ProfileError::AlreadyOpen);
    };
    let files = KeyFiles::with_kdf_cost(
        path,
        &PlatformFiles,
        crate::profile::environment::kdf_cost_of_this_build(),
    )?;
    create_database_as(path, key, (requested, false), account, (&files, &mut lock))
}

/// As [`create_database`]; `by_recovery` also writes the recovery mark.
/// `account` is the root key and the seed it seals; `files` and `lock` are the
/// key files of `path` and the profile lock the caller holds for it. The rename
/// is the store's durable promotion: a failed sync after it is an error.
///
/// # Errors
/// As [`create_database`], and [`KeyFileError::LockOfAnotherDatabase`](pigeon_store::error::KeyFileError::LockOfAnotherDatabase) with no
/// file touched when `lock` is not the lock of `path`.
#[cfg(test)]
pub(in crate::profile) fn create_database_as(
    path: &Path,
    key: &DatabaseKey,
    (requested, by_recovery): (Option<DeviceId>, bool),
    account: (&RootKey, &Seed),
    (files, lock): (&KeyFiles<'_>, &mut ProfileLock),
) -> Result<Database, ProfileError> {
    files.remove_staging(lock)?;
    let device_id = of_a_new_profile(requested)?;
    let built = files
        .create_staging_database(lock, key)
        .and_then(|database| write_records(&database, (device_id, by_recovery), account))
        .and_then(|()| files.promote_staging(lock));
    if let Err(error) = built {
        // The staging file holds nothing a retry needs.
        let _ = files.remove_staging(lock);
        return Err(error.into());
    }
    Ok(Database::open(path, key)?)
}

/// Writes the records a new profile holds from its first moment into its
/// staging database (the binding and the seed in one transaction,
/// `stored_seed::bind_with_seed`): the device id, the recovery mark when a
/// recovery makes the profile (`by_recovery`), and the account binding with the
/// sealed seed. The rename of the staging database comes only after them, so a
/// crash at any point leaves either no database file at the path or one that
/// holds the record: a profile without the record is only ever a true legacy
/// one, and a device that is not the first never reopens as device 1.
///
/// # Errors
/// [`StoreError`] of a record that cannot be written.
pub(in crate::profile) fn write_records(
    database: &Database,
    (device_id, by_recovery): (DeviceId, bool),
    (root_key, seed): (&RootKey, &Seed),
) -> Result<(), StoreError> {
    database.put(RECORD_NAME, &[device_id.get()])?;
    if by_recovery {
        recovery_mark::write(database)?;
    }
    stored_seed::bind_with_seed(database, root_key, seed)
}
