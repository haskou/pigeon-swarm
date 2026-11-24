// SPDX-License-Identifier: AGPL-3.0-only
//! The entries of a device that is not necessarily the first of its account
//! (the id `device.id.v1` holds, `devices::device_id`), and the two entries of a
//! recovery, which holds its seed already parsed.

use std::path::Path;

use pigeon_crypto::{device::DeviceId, seed::Seed};
use pigeon_store::key_files::PlatformFiles;

use crate::profile::{OpenMode, Profile, ProfileError, environment::DraftEnvironment};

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
}
