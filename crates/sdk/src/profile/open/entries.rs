// SPDX-License-Identifier: AGPL-3.0-only
//! [`Profile::open_or_create_in`] and the entries under it, down to the seam
//! that takes the profile lock (`open_in_as`) before any file of the profile is
//! read.

use std::path::Path;

use pigeon_crypto::{device::DeviceId, seed::Seed};
use pigeon_store::key_files::{FileSystem, PlatformFiles};

use crate::profile::{
    OpenMode, Profile, ProfileError,
    environment::{DraftEnvironment, Environment},
    error,
    key_protection::FirstRunChoice,
    stored_seed::SeedSource,
};

impl Profile {
    /// Opens the profile whose database is the file `database_path`, or creates
    /// it when it has no key file yet (the open chain is ADR 0028 section 2.5.8).
    ///
    /// `password` is the typed text as bytes (UTF-8). A new profile applies the
    /// set-time checks of ADR 0002 section 2.2 to it; an existing one only
    /// derives from it. `seed_bytes` (64 characters of `[0-9a-z]`) hedges the
    /// root key of a new profile and, for every profile, names the account the
    /// profile must belong to (the first open binds it).
    ///
    /// Argon2id runs for about a second and uses 256 MiB or more, so call this
    /// before the async runtime is busy, or on a blocking thread.
    ///
    /// # Errors
    /// [`ProfileError::Protection`] with `WrongPasswordOrFactor` for a wrong
    /// password; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be used; [`ProfileError::Seed`] for a seed
    /// that is not canonical; [`ProfileError::AccountMismatch`] when the
    /// profile belongs to the account of another seed;
    /// [`ProfileError::Store`] for a missing or damaged database or key file,
    /// or a database file without a key file; [`ProfileError::AlreadyOpen`]
    /// when another `Profile` on the same file is alive, in this process or
    /// another one.
    pub fn open_or_create(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
    ) -> Result<Self, ProfileError> {
        Self::open_or_create_in(
            database_path,
            password,
            seed_bytes,
            &DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create`], in `environment`: the profile is created
    /// or opened, and keeps every later read and write of its key files, at
    /// the Argon2id cost of `environment` ([`DraftEnvironment::with_kdf_cost`]).
    /// [`Profile::open_or_create`] is this call with
    /// [`DraftEnvironment::for_open`]; a product build has no other cost to
    /// give, and a test file passes the test cost of `pigeon-crypto`.
    ///
    /// The other options of an open are in `environment` too: the unlock budget
    /// ([`DraftEnvironment::with_unlock_budget`]), the clocks of the linking
    /// state ([`DraftEnvironment::with_linking_clocks`]) and the first-run
    /// choice for a new profile ([`DraftEnvironment::with_first_run_choice`]).
    ///
    /// # Errors
    /// As [`Profile::open_or_create`]. At the product cost
    /// ([`KdfCost::PRODUCTION`](pigeon_crypto::kdf::cost::KdfCost::PRODUCTION))
    /// a key file written at the test cost is refused as a malformed key file
    /// ([`ProfileError::Store`]) before any key is derived.
    pub fn open_or_create_in(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (spec section 3.4.3): an open entry parses the seed its caller passes, once"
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

    /// As [`Profile::open_or_create_in`], for a seed that is already parsed,
    /// in `environment` with `choice` as its first-run choice: the profile keeps
    /// the Argon2id cost of `environment`.
    pub(crate) fn open_or_create_with_seed_and_choice(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        choice: FirstRunChoice,
        environment: DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in(
            database_path,
            password,
            seed,
            &PlatformFiles,
            environment.with_first_run_choice(choice).environment(),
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
