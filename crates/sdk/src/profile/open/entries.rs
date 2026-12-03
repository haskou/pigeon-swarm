// SPDX-License-Identifier: AGPL-3.0-only
//! [`Profile::open_or_create_in`] and the entries under it, down to the seam
//! that takes the profile lock (`open_in_as`) before any file of the profile is
//! read.

use std::path::Path;

use pigeon_crypto::{device::DeviceId, seed::Seed};
use pigeon_store::key_files::{FileSystem, PlatformFiles};

use crate::profile::{
    OpenMode, Profile, ProfileError,
    environment::{Environment, ProfileEnvironment},
    error,
    stored_seed::SeedSource,
};

impl Profile {
    /// Opens the profile whose database is `database_path`, or creates it when
    /// it has no key file yet (ADR 0028 section 2.5.8); a new one applies the
    /// set-time password checks (ADR 0002 section 2.2). `seed_bytes` hedges a
    /// new root key and names the account. Blocking: Argon2id takes about a
    /// second and 256 MiB.
    ///
    /// # Errors
    /// `Protection`, `Password`, `Seed`, `AccountMismatch`, `Store`,
    /// `AlreadyOpen`.
    pub fn open_or_create(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
    ) -> Result<Self, ProfileError> {
        Self::open_or_create_in(
            database_path,
            password,
            seed_bytes,
            &ProfileEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create`], in `environment`: the profile keeps
    /// every later read and write of its key files at the Argon2id cost of
    /// `environment`. At the product cost a key file written at the test cost
    /// is refused as malformed.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`].
    pub fn open_or_create_in(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        environment: &ProfileEnvironment,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.7.2 item 3): an open entry parses the seed its caller passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_in(
            database_path,
            password,
            &seed,
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// As [`Profile::open_or_create_in`], for a seed that is already parsed: the
    /// profile keeps the Argon2id cost and the first-run choice of `environment`.
    pub(crate) fn open_or_create_with_seed(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        environment: &ProfileEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in(
            database_path,
            password,
            seed,
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// As [`Profile::open_or_create`], over the given file system
    /// and platform environment: the production path passes the real ones, a
    /// test passes a file system that fails a write or a memory reading that
    /// allows a raise.
    pub(crate) fn open_in(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (None, OpenMode::OpenOrCreate),
            file_system,
            environment,
        )
    }

    /// As [`Profile::open_in`], asking for the device id `requested` (`None`
    /// keeps the id an existing profile has and gives a new one the first id)
    /// and applying `mode` to a path that holds a profile or does not.
    ///
    /// `request` is the pair (device id, mode) so the signature stays short.
    pub(crate) fn open_in_as(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        request: (Option<DeviceId>, OpenMode),
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        // First of all, before any file of the profile is read or written: two
        // handles on one profile would hold two linking states (ADR 0025
        // section 2.8.4, rule A1).
        Self::open_from(
            error::take_the_lock(database_path)?,
            (database_path, password),
            SeedSource::Caller(seed),
            request,
            file_system,
            environment,
        )
    }
}
