// SPDX-License-Identifier: AGPL-3.0-only
//! Creating the key file and the database of a new profile (spec section 3.3,
//! ADR 0002, ADR 0008): the first half of [`Profile::open_or_create`](super::Profile).
//! The key file is written at the tier of the first-run selection
//! (`key_protection`, card PS-959): T1 through the attempt list and the OS
//! credential store when it answers, else T2.
//!
//! The order under the profile lock (spec section 3.15.7, "Order"): the staging
//! database is built and closed, then the key file is written beside it, then the
//! staging database is renamed onto the database path. A key file is never on
//! the disk without the staging database of its creation or its database, so a
//! creation that stopped at any point leaves a path the next creation takes:
//! a key file beside its staging database is cleared before the key file is
//! read ([`key_protection::clear_a_leftover_key_file`]), a path with no key file
//! is taken by the steps below, and a key file whose database was moved away is
//! never taken for a leftover.

use std::path::Path;

use pigeon_crypto::{device::DeviceId, local_protection::RootKey, password::Password, seed::Seed};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    database::Database,
    error::StoreError,
    key_files::{KeyFiles, PlatformFiles},
};

use super::{
    Environment, Profile, ProfileError,
    environment::DraftEnvironment,
    key_protection::{self, CreationFailure, FirstRunChoice, write_new_key_files},
};
use crate::profile::devices::device_id;

/// Creates a new profile: its staging database, which holds the device id from
/// its first moment (`device_id::write_records`), then the key file beside it,
/// then the rename that makes it the database the key file opens. The key file
/// is T1 or T2 by the selection and the first-run choice of `environment` (ADR
/// 0008 section 2.3 rule 3). `lock` is the profile lock the caller holds for
/// `database_path`: the key file is created and the staging database created,
/// removed and renamed under it (spec section 3.15.7, *Order*).
///
/// A failure leaves the path as it found it: while no key file of the creation
/// was begun the staging database goes alone; once the key-file write began, a
/// key file it left is removed by the one clearing of an incomplete creation
/// before the staging database. A failed sync after the rename leaves the database at its
/// path, which the clearing refuses, and the key file beside it opens it.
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
    let device_id = device_id::of_a_new_profile(requested)?;
    // A stale staging file from an earlier crash was never a profile: it goes
    // before anything of this creation is written.
    files.remove_staging(lock)?;
    let records = |database: &Database, root_key: &RootKey| {
        device_id::write_records(database, (device_id, by_recovery), (root_key, seed))
    };
    // The first bus call comes only now, after the two refusals that need no
    // store (holder SL-HOLD-PS959-r2 H6). Of two callers that both saw no
    // profile, the one that loses gets `AlreadyExists` and writes nothing.
    let written = write_new_key_files(files, lock, (&password, seed), &records, environment)
        .and_then(|keys| {
            files
                .promote_staging(lock)
                .map(|()| keys)
                .map_err(|error| CreationFailure::KeyFileBegun(error.into()))
        });
    match written {
        Ok((root_key, database_key)) => {
            let database = Database::open(database_path, &database_key)?;
            Ok((root_key, database))
        }
        Err(CreationFailure::BeforeTheKeyFile(error)) => {
            // The staging file holds nothing a retry needs.
            let _ = files.remove_staging(lock);
            Err(error)
        }
        Err(CreationFailure::KeyFileBegun(error)) => {
            // A database at the path (a sync that failed after the rename) is
            // refused by the clearing and kept with the key file that opens it.
            let cleared = key_protection::clear_a_leftover_key_file(files, lock, environment)
                // Without a key file of this creation only its staging database is left.
                .and_then(|()| files.remove_staging(lock));
            if let Err(leftover) = cleared {
                tracing::warn!(%leftover, "a file of a creation that failed could not be removed");
            }
            Err(error)
        }
    }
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
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (spec section 3.4.3): the creation entry parses the seed its caller typed or confirmed, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_or_create_with_seed_and_choice(
            database_path,
            password,
            &seed,
            choice,
            DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create_with_choice`], for a seed that is already
    /// parsed, in `environment` with `choice` as its first-run choice: the
    /// profile keeps the Argon2id cost of `environment`.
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
}
