// SPDX-License-Identifier: AGPL-3.0-only
//! Creating the key file and the database of a new profile (spec section 3.3;
//! ADR 0002; ADR 0008): the first half of `Profile::open_or_create`, at the
//! tier of the first-run selection (ADR 0008 section 2.10). The order is the
//! staged creation (spec section 3.15.7): a key file is never on the disk
//! without the staging database of its creation; one whose database was moved
//! away is never taken for a leftover.

use std::path::Path;

use pigeon_crypto::{
    device::DeviceId,
    local_protection::{RootKey, protection::Protection},
    password::Password,
    seed::Seed,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{database::Database, error::StoreError, key_files::KeyFiles};

use super::{
    Environment, ProfileError,
    key_protection::{NewKeys, write_new_key_files},
};
use crate::profile::{
    devices::device_id,
    open::staging::{self, CreatedBy, StagedDevice},
};

/// The device a new profile is created for: the id its caller asks for
/// (`None`: the first) and what makes the profile.
#[derive(Clone, Copy)]
pub(in crate::profile) struct NewDevice {
    /// The device id the caller asks for.
    pub(in crate::profile) requested: Option<DeviceId>,
    /// What makes the profile.
    pub(in crate::profile) created_by: CreatedBy,
}

/// Creates a new profile: its staging database (which holds the device id from
/// its first moment), then the key file beside it, then the rename that makes
/// it the database the key file opens, at the tier of the first-run choice of
/// `environment` (ADR 0008 section 2.3 rule 3), under the caller's `lock`.
/// Returns the root key, the database and the protection of the new wrap. A
/// failure leaves the path as found ([`write_new_key_files`]; spec 3.15.7).
pub(super) fn create(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    typed: &str,
    seed: &Seed,
    new_device: NewDevice,
    database_path: &Path,
    environment: &Environment,
) -> Result<(RootKey, Database, Protection), ProfileError> {
    // A database file without a key file cannot be opened by anyone: refuse
    // before anything is written, instead of stranding a new key file.
    if database_path.exists() {
        return Err(StoreError::StorageMissingOrPresent.into());
    }
    let password = Password::for_set(typed)?;
    let device_id = device_id::of_a_new_profile(new_device.requested)?;
    let staged = StagedDevice {
        device_id,
        created_by: new_device.created_by,
    };
    // A stale staging file from a crash was never a profile: it goes first.
    files.remove_staging(lock)?;
    let records = |database: &Database, root_key: &RootKey| {
        staging::write_records(database, staged, root_key, seed)
    };
    // The first bus call comes only now, after the refusals that need no
    // store (ADR 0008 section 2.10); the loser of a race writes nothing.
    #[expect(
        clippy::disallowed_methods,
        reason = "lifecycle set: the one caller of the key-file writer, which lends the new root key to its records closure (ADR 0028 section 2.5.5, holder 2)"
    )]
    let NewKeys {
        root_key,
        database_key,
        protection,
    } = write_new_key_files(files, lock, &password, seed, &records, environment)?;
    let database = Database::open(database_path, &database_key)?;
    Ok((root_key, database, protection))
}
