// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 2 to 4 of the activation order (module documentation of `activate`),
//! and the removal of what an activation that did not finish leaves: the
//! staging database, the key file, the rename, and the names they use.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use pigeon_crypto::{
    device::DeviceId, identity_records::device_list::VerifiedDeviceList, seed::Seed,
};
use pigeon_platform::{key_files::SiblingFile, profile_lock::ProfileLock};
use pigeon_store::{
    database::Database,
    device_state::DeviceState,
    error::StoreError,
    key_files::{FileSystem, KeyFile, KeyFiles},
    own_mailboxes::{self, OwnMailbox},
};

use super::{
    carried,
    secrets::{SealedMailbox, Secrets},
};
use crate::{
    error::SdkError,
    linking::CarriedGrant,
    profile::{
        activation_records::ActivationRecords, device_id::RECORD_NAME,
        own_observation::write_activation_baseline, stored_seed,
    },
};

/// Steps 2 to 4: the staging database, the key file, the rename.
///
/// `seed` is the seed of the linked account (checked against the draft's
/// account before), sealed in step 2 with the account binding. `lock` is the
/// profile lock of `database_path`: the key file is created under it (card
/// PS-865).
pub(super) fn build(
    secrets: &Secrets,
    database_path: &Path,
    (device_id, seed): (DeviceId, &Seed),
    (grants, records): (&[CarriedGrant], &ActivationRecords),
    lists: (&VerifiedDeviceList, &VerifiedDeviceList),
    (key_files, lock): (&KeyFiles<'_>, &mut ProfileLock),
) -> Result<(), StoreError> {
    let staging = staging_path(database_path);
    stage_database(
        secrets,
        &staging,
        (device_id, seed),
        (grants, records),
        lists,
    )?;
    let key_file = KeyFile {
        root_key: secrets
            .wrapped_root_key
            .clone()
            .ok_or(StoreError::NoProfile)?,
        database_key: secrets
            .wrapped_database_key
            .clone()
            .ok_or(StoreError::NoProfile)?,
    };
    key_files.create(lock, &key_file, None)?;
    std::fs::rename(&staging, database_path)?;
    Ok(())
}

/// Step 2: everything the profile database holds, in the staging database.
fn stage_database(
    secrets: &Secrets,
    staging: &Path,
    (device_id, seed): (DeviceId, &Seed),
    (grants, records): (&[CarriedGrant], &ActivationRecords),
    (provisioning, activation): (&VerifiedDeviceList, &VerifiedDeviceList),
) -> Result<(), StoreError> {
    let root_key = secrets.root_key()?;
    let database_key = secrets.database_key.as_ref().ok_or(StoreError::NoProfile)?;
    let device_key = secrets.device_key.as_ref().ok_or(StoreError::NoProfile)?;
    let database = Database::create(staging, database_key)?;
    database.put(RECORD_NAME, &[device_id.get()])?;
    // The account binding and the sealed seed in one transaction (PS-826,
    // spec section 3.4 invariant 2): the linked profile reopens with the
    // password alone from its first moment, with no window after the rename.
    stored_seed::bind_with_seed(&database, root_key, seed)?;
    DeviceState::store_new(&database, root_key, device_key, secrets.registration_id)?;
    for (network, sealed) in &secrets.mailboxes {
        let loaded = store_mailbox(&database, secrets, network, sealed)?;
        record_registrations(&database, secrets, &loaded)?;
    }
    carried::store(&database, root_key, grants, records)?;
    // The first observed set of the profile, with L and T, written with the
    // rest of the profile so the staging database stays the unit of atomicity
    // (ADR 0027 section 2.6, "A newly linked device").
    let own_key = device_key.public_key().map_err(|_| StoreError::NoProfile)?;
    write_activation_baseline(&database, provisioning, activation, &own_key)
        .map_err(|error| baseline_failure(&error))?;
    Ok(())
}

/// The store error an activation reports for a baseline that could not be
/// written: the activation fails and leaves nothing (the staging database is
/// removed), so the lists that do not make a baseline never produce a profile.
fn baseline_failure(error: &SdkError) -> StoreError {
    match *error {
        SdkError::Store(store) => store,
        _ => StoreError::ObservedSetMalformed,
    }
}

/// Stores the mailbox of `network` and returns it as the store holds it.
fn store_mailbox(
    database: &Database,
    secrets: &Secrets,
    network: &pigeon_proto::identity_records::NetworkId,
    sealed: &SealedMailbox,
) -> Result<OwnMailbox, StoreError> {
    let root_key = secrets.root_key()?;
    let held = sealed.open(root_key, network)?;
    own_mailboxes::create(
        database,
        root_key,
        network,
        held.mailbox_key(),
        held.write_key(),
        held.registration_version(),
    )?;
    own_mailboxes::load(database, root_key, network)?.ok_or(StoreError::OwnMailboxMalformed)
}

/// Records the nodes that accepted the version `loaded` is at. The record is
/// made with the loaded value: the store refuses an in-memory one.
fn record_registrations(
    database: &Database,
    secrets: &Secrets,
    loaded: &OwnMailbox,
) -> Result<(), StoreError> {
    for ((network, node), record) in &secrets.registrations {
        let names_loaded = network == loaded.network()
            && record.mailbox_id == loaded.mailbox_id()
            && record.version == loaded.registration_version();
        if names_loaded {
            own_mailboxes::mark_registered(database, loaded, node)?;
        }
    }
    Ok(())
}

/// `<db>.creating`, by the rendering of the platform's
/// `SiblingFile::Staging`, so the path the staging database is written at is
/// the file `remove_staging` removes.
pub(super) fn staging_path(database_path: &Path) -> PathBuf {
    let mut name: OsString = database_path.as_os_str().to_owned();
    name.push(SiblingFile::Staging.suffix());
    name.into()
}

/// Removes the staging database and its journal, through targets minted from
/// `lock`, the profile lock of the database (card PS-865: no file beside a
/// profile is removed without it).
pub(super) fn remove_staging(
    lock: &mut ProfileLock,
    files: &dyn FileSystem,
) -> Result<(), StoreError> {
    let mut first_failure = None;
    for file in [SiblingFile::Staging, SiblingFile::StagingJournal] {
        if let Err(error) = files.remove(lock.sibling_target(file)) {
            first_failure.get_or_insert(StoreError::from(error));
        }
    }
    first_failure.map_or(Ok(()), Err)
}

/// Removes what an activation that did not finish leaves: the staging
/// database, and a key file with no database, which the store removes only
/// when no database file is there (`KeyFiles::remove_incomplete_creation`,
/// under `lock`). Tries both and returns the first failure.
pub(super) fn clear_incomplete(
    key_files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    files: &dyn FileSystem,
) -> Result<(), StoreError> {
    let staging = remove_staging(lock, files);
    let key_file = key_files.remove_incomplete_creation(lock);
    staging.and(key_file)
}
