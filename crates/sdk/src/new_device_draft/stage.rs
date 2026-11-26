// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 1 to 4 of the activation order (module documentation of `activate`):
//! the clearing of an earlier attempt, the tier, the staging database, the key
//! file, the rename. The creation of the staging database, the rename and every
//! removal of what an activation that did not finish leaves are store calls
//! under the profile lock (`KeyFiles::create_staging_database`,
//! `promote_staging`, `remove_staging`, `clear_incomplete_creation`): this
//! module spells no path of the staging database.
//!
//! On T1 the draft's root key is re-wrapped onto the OS credential store under a recorded attempt,
//! the staging database is built under the lock that attempt holds, and the key file is written
//! from the re-wrap alone: the draft's password-only wrap is never written. The clean-up of the
//! attempt list runs after each clearing, also one that failed, never before one (P3).
//!
//! Every clearing is the one clearing of an incomplete creation of the profile
//! (`key_protection::clear_incomplete_creation`), as at the creation of a
//! profile: a key file whose database the user moved away is no leftover, so
//! the activation refuses that path with nothing removed and no clean-up.

use std::{fs, io, path::Path};

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    device::DeviceId,
    identity_records::device_list::VerifiedDeviceList,
    local_protection::{WrappedRootKey, database_key::WrappedDatabaseKey},
    password::Password,
    seed::Seed,
};
use pigeon_platform::{
    clock::Clock,
    profile_lock::{LockError, ProfileLock},
};
use pigeon_store::{
    database::Database,
    device_state::DeviceState,
    error::{KeyFileError, MailboxError, OwnDeviceError, StoreError},
    key_files::{KeyFile, KeyFiles},
    own_mailboxes::{self, OwnMailbox},
    own_records::OwnRecords,
};

use super::{
    activate::{ActivationError, Ports},
    carried, kept_records,
    secrets::{SealedMailbox, Secrets},
};
use crate::{
    error::SdkError,
    linking::ReceivedCarriedGrant,
    profile::{
        FirstRunChoice, ProfileError,
        activation_records::ActivationRecords,
        devices::{device_id::RECORD_NAME, own_observation::write_activation_baseline},
        environment::Environment,
        key_protection::{
            Clearing, DraftKeys, LinkedKeyFiles, begin_linked_t1, clear_incomplete_creation,
        },
        stored_seed,
    },
};

/// What the activation writes into the profile of the new device.
pub(super) struct ProfileContent<'a> {
    /// The draft.
    pub(super) secrets: &'a Secrets,
    /// The device id of the linking.
    pub(super) device_id: DeviceId,
    /// The seed of the linked account, sealed with the account binding.
    pub(super) seed: &'a Seed,
    /// The grants the provisioning carried.
    pub(super) grants: &'a [ReceivedCarriedGrant],
    /// The accepted correspondents the provisioning carried.
    pub(super) correspondents: &'a [[u8; ACCOUNT_ID_LEN]],
    /// The records of the linking.
    pub(super) records: &'a ActivationRecords,
    /// The `DeviceList` of the provisioning and the one that lists the device.
    pub(super) lists: (&'a VerifiedDeviceList, &'a VerifiedDeviceList),
    /// The device's own records, verified (`kept_records::verify`).
    pub(super) own_records: &'a OwnRecords,
}

/// How the build of steps 2 to 4 failed.
enum BuildFailure {
    /// The tier or the T1 set-up refused before the staging database was made:
    /// nothing is written but, on T1, the record of the attempt.
    KeyProtection(ProfileError),
    /// A step of the store failed.
    Store(StoreError),
}

impl From<StoreError> for BuildFailure {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Steps 1 to 4 of the module documentation of `activate`, under the choice of
/// the caller. Returns the profile lock of `database_path`, held since before
/// the path was looked at again, for the open of step 5. Under that lock the key file and the
/// staging database are created, renamed and removed, and the leftovers of an earlier activation
/// that did not finish are removed: a key file without a database, a staging database and the
/// locators. A creator in flight in another process holds the same lock, so its key file is never
/// taken for a leftover; before step 5 no profile exists, so none of those can be a profile.
pub(super) fn write_profile(
    content: &ProfileContent<'_>,
    database_path: &Path,
    ports: &Ports<'_>,
    (environment, choice): (&Environment, FirstRunChoice),
) -> Result<ProfileLock, ActivationError> {
    refuse_anything_at(database_path, ports.stat)?;
    // Every file of the new profile is written and removed under its lock, and the path is
    // looked at again once it is held.
    let mut lock = ProfileLock::acquire(database_path).map_err(lock_failure)?;
    refuse_anything_at(database_path, ports.stat)?;
    let key_files = KeyFiles::with_kdf_cost(database_path, ports.files, environment.kdf_cost())
        .map_err(ActivationError::Step)?;
    clear_an_earlier_attempt(&key_files, &mut lock, environment)?;
    match build_on_its_tier(content, (&key_files, &mut lock), (environment, choice)) {
        Ok(()) => Ok(lock),
        Err(BuildFailure::KeyProtection(error)) => Err(ActivationError::KeyProtection(error)),
        // Another creator's key file is theirs; only the staging file is ours.
        Err(BuildFailure::Store(StoreError::KeyFile(KeyFileError::AlreadyExists))) => {
            key_files
                .remove_staging(&mut lock)
                .map_err(ActivationError::Leftover)?;
            Err(ActivationError::AlreadyExists)
        }
        Err(BuildFailure::Store(error)) => {
            // P3 runs inside, after the clearing, also one that failed (spec
            // section 3.15.7, *Clean-up*), once, before the error returns.
            match clear_incomplete_creation(&key_files, &mut lock, environment) {
                Ok(Clearing::Cleared) => Err(ActivationError::Step(error)),
                // A sync that failed after the rename: the database is there.
                Ok(Clearing::ProfileThere) => Err(ActivationError::Leftover(error)),
                Err(leftover) => {
                    tracing::warn!(%leftover, "a file of an activation that failed could not be removed");
                    Err(ActivationError::Leftover(error))
                }
            }
        }
    }
}

/// The second half of step 1: the leftovers of an earlier activation at this
/// path go, then the attempt list of the path is cleaned up (P3). A profile at
/// the path (a key file whose database moved away) is
/// [`ActivationError::AlreadyExists`], with nothing removed. The name of a T1 locator is listed
/// before its file goes; one that cannot be listed stays in its file with a warning, and the
/// activation goes on (ADR 0008 section 2.10).
fn clear_an_earlier_attempt(
    key_files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
) -> Result<(), ActivationError> {
    match clear_incomplete_creation(key_files, lock, environment) {
        Ok(Clearing::Cleared) => Ok(()),
        Ok(Clearing::ProfileThere) => Err(ActivationError::AlreadyExists),
        Err(error) => Err(ActivationError::Leftover(error)),
    }
}

/// Steps 2 to 4 at the tier of the selection and `choice`: the staging database, the key file,
/// the rename. The key file is created exclusively (on T1 from the re-wrap only, never the
/// draft's password-only wrap); losing the race to another creator is
/// [`ActivationError::AlreadyExists`] and leaves that creator's key file alone. The rename is the
/// store's durable promotion, after the key file, never onto a database file and synced before it
/// counts: a failure before it leaves the key file and the staging file, and a power loss or a
/// failed sync once it returned leaves the database and its key file.
///
/// `lock` is the profile lock of the database `key_files` names: the staging
/// database is created, the key file is created and the staging database renamed
/// under it; on T1 the attempt holds it from the
/// record to the key file.
fn build_on_its_tier(
    content: &ProfileContent<'_>,
    (key_files, lock): (&KeyFiles<'_>, &mut ProfileLock),
    (environment, choice): (&Environment, FirstRunChoice),
) -> Result<(), BuildFailure> {
    let secrets = content.secrets;
    let (root_key, database_key) = draft_wraps(secrets)?;
    let typed = secrets
        .password
        .as_ref()
        .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
    let password = Password::for_set(typed)
        .map_err(|error| BuildFailure::KeyProtection(ProfileError::Password(error)))?;
    let draft = DraftKeys {
        root_key: &root_key,
        database_key: &database_key,
        password: &password,
    };
    let linked = begin_linked_t1(key_files, lock, &draft, environment, choice)
        .map_err(BuildFailure::KeyProtection)?;
    match linked {
        LinkedKeyFiles::OsKeychain(mut linked) => {
            let key = secrets
                .database_key
                .as_ref()
                .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
            let database = linked.create_staging_database(key_files, key)?;
            fill_staging(&database, content, environment.wall_clock())?;
            drop(database);
            linked.write_key_files(key_files)?;
            Ok(key_files.promote_staging(lock)?)
        }
        LinkedKeyFiles::PasswordOnly => Ok(build_password_only(
            content,
            (key_files, lock),
            environment.wall_clock(),
        )?),
    }
}

/// Steps 2 to 4 on T2: the draft's own wraps. `seed` is
/// the seed of the linked account (checked against the draft's account before),
/// sealed in step 2 with the account binding. The scene of the tests that build
/// a profile the activation would write; the activation itself goes through
/// `build_on_its_tier`.
#[cfg(test)]
pub(super) fn build(
    secrets: &Secrets,
    (device_id, seed): (DeviceId, &Seed),
    (grants, correspondents, records): (
        &[ReceivedCarriedGrant],
        &[[u8; ACCOUNT_ID_LEN]],
        &ActivationRecords,
    ),
    (lists, own_records): ((&VerifiedDeviceList, &VerifiedDeviceList), &OwnRecords),
    (key_files, lock): (&KeyFiles<'_>, &mut ProfileLock),
) -> Result<(), StoreError> {
    let content = ProfileContent {
        secrets,
        device_id,
        seed,
        grants,
        correspondents,
        records,
        lists,
        own_records,
    };
    build_password_only(
        &content,
        (key_files, lock),
        &pigeon_platform::clock::SystemClock,
    )
}

/// The T2 form of steps 2 to 4.
fn build_password_only(
    content: &ProfileContent<'_>,
    (key_files, lock): (&KeyFiles<'_>, &mut ProfileLock),
    wall_clock: &dyn Clock,
) -> Result<(), StoreError> {
    let secrets = content.secrets;
    let key = secrets
        .database_key
        .as_ref()
        .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
    let database = key_files.create_staging_database(lock, key)?;
    fill_staging(&database, content, wall_clock)?;
    drop(database);
    let (root_key, database_key) = draft_wraps(secrets)?;
    let key_file = KeyFile {
        root_key,
        database_key,
    };
    key_files.create(lock, &key_file, None)?;
    key_files.promote_staging(lock)
}

/// The password-only wrap of the draft's root key and its wrapped database key.
fn draft_wraps(secrets: &Secrets) -> Result<(WrappedRootKey, WrappedDatabaseKey), StoreError> {
    Ok((
        secrets
            .wrapped_root_key
            .clone()
            .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?,
        secrets
            .wrapped_database_key
            .clone()
            .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?,
    ))
}

/// Step 2: everything the profile database holds, in the staging database the store created
/// under the lock. `store_new` and `create` have no transaction form, so the staging database is
/// the unit of atomicity: a failure in any step leaves a staging file and nothing else.
fn fill_staging(
    database: &Database,
    content: &ProfileContent<'_>,
    wall_clock: &dyn Clock,
) -> Result<(), StoreError> {
    let secrets = content.secrets;
    let root_key = secrets.root_key()?;
    let device_key = secrets
        .device_key
        .as_ref()
        .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
    database.put(RECORD_NAME, &[content.device_id.get()])?;
    // The account binding and the sealed seed in one transaction (spec section 3.4 invariant 2):
    // the linked profile reopens with the password alone from its first moment, with no window
    // after the rename.
    stored_seed::bind_with_seed(database, root_key, content.seed)?;
    DeviceState::store_new(database, root_key, device_key, secrets.registration_id)?;
    for (network, sealed) in &secrets.mailboxes {
        let loaded = store_mailbox(database, secrets, network, sealed)?;
        record_registrations(database, secrets, &loaded)?;
    }
    carried::store(
        database,
        root_key,
        content.grants,
        content.correspondents,
        content.records,
    )?;
    // The first observed set of the profile, with L and T, written with the
    // rest of the profile so the staging database stays the unit of atomicity
    // (ADR 0027 section 2.6, "A newly linked device").
    let own_key = device_key
        .public_key()
        .map_err(|_| StoreError::KeyFile(KeyFileError::NoProfile))?;
    let (provisioning, activation) = content.lists;
    write_activation_baseline(
        database,
        (provisioning, activation),
        &own_key,
        (root_key, wall_clock),
    )
    .map_err(|error| baseline_failure(&error))?;
    // The device's own records, after the baseline: the store takes the
    // observation of the activation list as the proof that the list it keeps
    // was observed (spec section 3.8.10, "Success is activation").
    kept_records::store(database, content.own_records, content.lists, &own_key)?;
    Ok(())
}

/// The first half of step 1: only a path that is certainly free goes on. A path that holds
/// anything (a database file, a directory, a link) is [`ActivationError::AlreadyExists`] and one
/// whose state cannot be read is [`ActivationError::Step`]; nothing is read, written or removed.
/// An entry that cannot be inspected is never taken for a free path, because step 1 then removes
/// the key file next to it.
fn refuse_anything_at(
    database_path: &Path,
    stat: &dyn Fn(&Path) -> io::Result<fs::Metadata>,
) -> Result<(), ActivationError> {
    match stat(database_path) {
        Ok(_) => Err(ActivationError::AlreadyExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ActivationError::Step(StoreError::from(error))),
    }
}

/// The activation error of a profile lock that could not be taken: a held lock
/// means another handle has a profile at the path open, or is making one; a
/// refused target is [`ActivationError::TargetRefused`].
fn lock_failure(error: LockError) -> ActivationError {
    match error {
        LockError::AlreadyHeld => ActivationError::AlreadyExists,
        LockError::TargetRefused(refused) => ActivationError::TargetRefused(refused),
        LockError::Io(error) => ActivationError::Step(StoreError::from(error)),
    }
}

/// The store error an activation reports for a baseline that could not be
/// written: the activation fails and leaves nothing (the staging database is
/// removed), so the lists that do not make a baseline never produce a profile.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`SdkError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
)]
fn baseline_failure(error: &SdkError) -> StoreError {
    match *error {
        SdkError::Store(store) => store,
        _ => StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed),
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
    own_mailboxes::load(database, root_key, network)?
        .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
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

#[cfg(test)]
mod target_tests;
