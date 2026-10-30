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

use pigeon_core::{
    account::{Account, FIRST_DEVICE_ID},
    error::CoreError,
};
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::{device::DeviceId, seed::Seed};
use pigeon_store::{database::Database, error::StoreError, key_files::PlatformFiles};

use super::{Environment, OpenMode, Profile, ProfileError, recovery_mark};
use crate::error::SdkError;

/// The name of the record in the database. The new device's draft writes the
/// same record when it activates (`new_device_draft`).
pub(crate) const RECORD_NAME: &str = "device.id.v1";

/// Suffix of the database file while its record is written (see
/// [`create_database`]). The new device's draft stages its database under the
/// same suffix when it activates (`new_device_draft`), so there is one name.
pub(crate) const STAGING_SUFFIX: &str = ".creating";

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
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_in_as(
            database_path,
            password,
            &seed,
            (Some(device_id), OpenMode::OpenOrCreate),
            &PlatformFiles,
            &Environment::for_open(),
        )
    }

    /// Creates the profile of a recovering device at `database_path` with
    /// `device_id`, for a seed that is already parsed (recovery from the seed
    /// holds it as a `Seed` from the first moment, `crate::recovery`).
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
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (Some(device_id), OpenMode::CreateNew),
            &PlatformFiles,
            &Environment::for_open(),
        )
    }

    /// Opens the profile of an interrupted recovery at `database_path`, which
    /// must be there: it keeps the device id it was made with, and nothing is
    /// created when the path holds none ([`StoreError::NoProfile`]).
    ///
    /// # Errors
    /// As [`Profile::open_or_create`] for an existing profile, and
    /// [`ProfileError::Store`] with `NoProfile` when there is none.
    pub(crate) fn open_existing_with_seed(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (None, OpenMode::OpenExisting),
            &PlatformFiles,
            &Environment::for_open(),
        )
    }

    /// As [`Profile::open_existing_with_seed`], and also a profile whose listing
    /// is unconfirmed: the profile of a recovery that kept it after a
    /// `DeviceList` may have reached a node (`own_records::listing`). Only the
    /// recovery that made the profile calls it, to finish it, give it up or
    /// resume it.
    ///
    /// # Errors
    /// As [`Profile::open_existing_with_seed`].
    pub(crate) fn open_unconfirmed_with_seed(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (None, OpenMode::OpenUnconfirmed),
            &PlatformFiles,
            &Environment::for_open(),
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
    /// bundle, session and first message of the account carries them.
    ///
    /// # Errors
    /// [`SdkError::Core`] unless the seed is canonical; the error holds no seed
    /// byte.
    pub fn account(&self, seed_bytes: &[u8]) -> Result<Account, SdkError> {
        let seed = Seed::from_provisioning(seed_bytes).map_err(CoreError::InvalidSeed)?;
        Ok(Account::for_device(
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
pub(super) fn bind_or_check(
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

/// Creates the database file of a new profile **with its device id already
/// in it**: the file is built under a staging name, the record is written, and
/// only then is the file renamed (atomically) to `path`. A crash at any point
/// leaves either no database file at `path` or one that holds the record, so a
/// profile without the record is only ever a true legacy one and a device that
/// is not the first never reopens as device 1.
///
/// A stale staging file from an earlier crash is replaced: it was never a
/// profile, and no key or record was ever published from it.
///
/// # Errors
/// [`ProfileError::Store`] for the database, the record or the rename; the
/// staging file is removed again on failure.
#[cfg(test)]
pub(super) fn create_database(
    path: &Path,
    key: &DatabaseKey,
    requested: Option<DeviceId>,
) -> Result<Database, ProfileError> {
    create_database_as(path, key, requested, false)
}

/// As [`create_database`]; `by_recovery` also writes the recovery mark
/// (`recovery_mark`) in the same staged file, so the fact "a recovery made this
/// profile" is on disk from the first moment the profile exists.
///
/// # Errors
/// As [`create_database`].
pub(super) fn create_database_as(
    path: &Path,
    key: &DatabaseKey,
    requested: Option<DeviceId>,
    by_recovery: bool,
) -> Result<Database, ProfileError> {
    let mut staging_name = path.as_os_str().to_owned();
    staging_name.push(STAGING_SUFFIX);
    let staging = Path::new(&staging_name);
    match std::fs::remove_file(staging) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::from(error).into()),
    }
    let built = stage(staging, key, requested.map_or_else(first, Ok)?, by_recovery)
        .and_then(|()| std::fs::rename(staging, path).map_err(StoreError::from));
    if let Err(error) = built {
        // The staging file holds nothing a retry needs.
        let _ = std::fs::remove_file(staging);
        return Err(error.into());
    }
    Ok(Database::open(path, key)?)
}

/// Creates the staging database and writes the records, then closes it.
fn stage(
    staging: &Path,
    key: &DatabaseKey,
    device_id: DeviceId,
    by_recovery: bool,
) -> Result<(), StoreError> {
    let database = Database::create(staging, key)?;
    database.put(RECORD_NAME, &[device_id.get()])?;
    if by_recovery {
        recovery_mark::write(&database)?;
    }
    Ok(())
}
