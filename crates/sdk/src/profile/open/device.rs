// SPDX-License-Identifier: AGPL-3.0-only
//! The entries of a device that is not necessarily the first of its account
//! (the id `device.id.v1` holds, `devices::device_id`), and the two entries of a
//! recovery, which holds its seed already parsed.

use std::path::Path;

use pigeon_crypto::{device::DeviceId as CryptoDeviceId, seed::Seed};
use pigeon_store::key_files::PlatformFiles;

use crate::{
    identifiers::DeviceId,
    profile::{OpenMode, OpenRequest, Profile, ProfileError, environment::ProfileEnvironment},
};

impl Profile {
    /// As [`Profile::open_or_create_in`], for a device that is not necessarily
    /// the first of its account: a profile made by this call keeps `device_id`,
    /// an existing one must hold that id (the lowest free id of the verified
    /// list, ADR 0025 A9).
    ///
    /// # Errors
    /// As there, and `DeviceIdMismatch`.
    pub fn open_or_create_as_device_in(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        device_id: DeviceId,
        environment: &ProfileEnvironment,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.7.2 item 3): the open entry for a device id parses the seed its caller passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_in_as(
            database_path,
            password,
            &seed,
            OpenRequest {
                device_id: Some(device_id.to_crypto()),
                mode: OpenMode::OpenOrCreate,
            },
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// Creates the profile of a recovering device at `database_path` with
    /// `device_id`, for a seed already parsed, in `environment`. A path that
    /// holds a profile is refused with `AlreadyExists` and not opened, so of
    /// two callers that race on one path only one holds the profile it made
    /// (the key file is created exclusively).
    pub(crate) fn create_with_seed_as_device(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        device_id: CryptoDeviceId,
        environment: &ProfileEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            OpenRequest {
                device_id: Some(device_id),
                mode: OpenMode::CreateNew,
            },
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// Opens the profile of an interrupted recovery at `database_path`, which
    /// must be there, also when its listing is unconfirmed (nothing is created
    /// otherwise, `KeyFileError::NoProfile`). Only the recovery that made the
    /// profile calls it, to finish, give up or resume it, in the environment
    /// the recovery began in.
    pub(crate) fn open_unconfirmed_with_seed(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        environment: &ProfileEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            OpenRequest {
                device_id: None,
                mode: OpenMode::OpenUnconfirmed,
            },
            &PlatformFiles,
            environment.environment(),
        )
    }
}
