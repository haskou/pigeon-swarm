// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 1 to 4 of the activation order (module documentation of `activate`):
//! the clearing of an earlier attempt, the tier, the staging database, the key
//! file, the rename. Steps 2 to 4 and the undoing of their failure are the one
//! staged creation of a profile (`key_protection::create_staged`), which the
//! identity and a recovery use too; this module only fills the staging database
//! with the records of a linked device and maps the failure to an
//! [`ActivationError`]. It spells no path of the staging database: creating it,
//! the rename and every removal of what an unfinished activation leaves are
//! store calls under the profile lock (`KeyFiles::create_staging_database`,
//! `promote_staging`, `remove_staging`, `clear_incomplete_creation`).
//! On T1 the draft's root key is re-wrapped onto the OS credential store under
//! a recorded attempt, the staging database is built under the lock it holds,
//! and only the re-wrap is written to the key file, never the draft's
//! password-only wrap. A key file whose database the user moved away is no
//! leftover: it is refused, nothing removed (`key_protection::clean_up`).

use std::{fs, io, num::NonZeroU64, path::Path};

use pigeon_core::rotation::DelayDraw;
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    device::DeviceId,
    error::CryptoError,
    identity_records::device_list::VerifiedDeviceList,
    local_protection::{RootKey, WrappedRootKey, database_key::WrappedDatabaseKey},
    password::Password,
    random::uniform::uniform_below,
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
    key_files::KeyFiles,
    own_mailboxes::{self, OwnMailbox},
    own_records::OwnRecords,
};

#[cfg(test)]
use pigeon_store::key_files::KeyFile;

use super::{
    activate::{ActivationError, Ports},
    carried, kept_records,
    leftovers::LeftoverRecord,
    secrets::{SealedMailbox, Secrets},
};
use crate::{
    error::SdkError,
    linking::ReceivedCarriedGrant,
    profile::{
        ProfileError, ROTATION_DELAY_USE,
        activation_records::ActivationRecords,
        devices::{device_id::RECORD_NAME, own_observation::write_activation_baseline},
        environment::Environment,
        key_protection::{
            Clearing, DraftKeys, Failed, KeyFileTier, Left, StagedFailure, begin_linked_t1,
            clear_incomplete_creation, create_staged,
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
    /// The draft lacks a secret the profile is made of: nothing is written.
    Draft(StoreError),
    /// A step of the staged creation failed and was undone.
    Staged(Failed),
}

impl From<StoreError> for BuildFailure {
    fn from(error: StoreError) -> Self {
        Self::Draft(error)
    }
}

/// Steps 1 to 4 of the module documentation of `activate`, under the first-run choice of
/// `environment`. Returns the profile lock of `database_path`, held since before
/// the path was looked at again, for the open of step 5. Under that lock the key file and the
/// staging database are created, renamed and removed, and the leftovers of an earlier activation
/// that did not finish are removed: a key file without a database, a staging database and the
/// locators. A creator in flight in another process holds the same lock, so its key file is never
/// taken for a leftover; before step 5 no profile exists, so none of those can be a profile.
///
/// `leftovers` is written only here, under the lock: the path is recorded when the activation
/// returns [`ActivationError::Leftover`] and forgotten when step 1 finds nothing left or a
/// profile (ADR 0025 R19).
pub(super) fn write_profile(
    content: &ProfileContent<'_>,
    database_path: &Path,
    ports: &Ports<'_>,
    environment: &Environment,
    leftovers: &LeftoverRecord,
) -> Result<ProfileLock, ActivationError> {
    refuse_anything_at(database_path, ports.stat)?;
    // Every file of the new profile is written and removed under its lock, and the path is
    // looked at again once it is held.
    let mut lock = ProfileLock::acquire(database_path).map_err(lock_failure)?;
    refuse_anything_at(database_path, ports.stat)?;
    let key_files = KeyFiles::with_kdf_cost(database_path, ports.files, environment.kdf_cost())
        .map_err(ActivationError::Step)?;
    clear_an_earlier_attempt(
        &key_files,
        &mut lock,
        environment,
        (leftovers, database_path),
    )?;
    match build_on_its_tier(content, (&key_files, &mut lock), environment) {
        Ok(()) => Ok(lock),
        Err(failure) => {
            let error = activation_error_of(failure);
            if matches!(error, ActivationError::Leftover(_)) {
                leftovers.insert(database_path);
            }
            Err(error)
        }
    }
}

/// The activation error of a build that failed. A step of the staged creation
/// that failed has been undone (the staged creation's undoing runs P3 after a
/// clearing, also one that failed, once, before the error returns): [`ActivationError::Step`]
/// when nothing is left, [`ActivationError::WrittenUnsynced`] when the database is at
/// the path (a sync that failed after the rename), [`ActivationError::Leftover`] when a
/// file could not go, and [`ActivationError::AlreadyExists`] for another creator's key
/// file, which is theirs: only the staging file was ours.
fn activation_error_of(failure: BuildFailure) -> ActivationError {
    match failure {
        BuildFailure::KeyProtection(error) => ActivationError::KeyProtection(error),
        BuildFailure::Draft(error) => ActivationError::Step(error),
        BuildFailure::Staged(Failed { error, left, .. }) => {
            let lost_the_race = matches!(error, StoreError::KeyFile(KeyFileError::AlreadyExists));
            match left {
                Left::Nothing if lost_the_race => ActivationError::AlreadyExists,
                Left::Nothing => ActivationError::Step(error),
                Left::Stuck(leftover) if lost_the_race => ActivationError::Leftover(leftover),
                Left::Stuck(_) => ActivationError::Leftover(error),
                Left::ProfileThere => ActivationError::WrittenUnsynced(error),
            }
        }
    }
}

/// The second half of step 1: the leftovers of an earlier activation at this
/// path go, then the attempt list of the path is cleaned up (P3). A profile at
/// the path (a key file whose database moved away) is
/// [`ActivationError::AlreadyExists`], with nothing removed. The name of a T1 locator is listed
/// before its file goes; one that cannot be listed stays in its file with a warning, and the
/// activation goes on (ADR 0008 section 2.10). The path of `record` is forgotten once the
/// clearing found nothing left or a profile, and recorded when it failed.
fn clear_an_earlier_attempt(
    key_files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
    (record, database_path): (&LeftoverRecord, &Path),
) -> Result<(), ActivationError> {
    match clear_incomplete_creation(key_files, lock, environment) {
        Ok(Clearing::Cleared) => {
            record.forget(database_path);
            Ok(())
        }
        Ok(Clearing::ProfileThere) => {
            record.forget(database_path);
            Err(ActivationError::AlreadyExists)
        }
        Err(error) => {
            record.insert(database_path);
            Err(ActivationError::Leftover(error.into()))
        }
    }
}

/// Steps 2 to 4 at the tier of the selection and the first-run choice of
/// `environment`: the staging database, the key file, the rename. The key file is created exclusively (on T1 from the re-wrap only, never the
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
    environment: &Environment,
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
    stage_profile(content, (key_files, lock), environment, |lock| {
        begin_linked_t1(key_files, lock, &draft, environment)
    })
}

/// Steps 2 to 4 on T2: the draft's own wraps. `seed` is
/// the seed of the linked account (checked against the draft's account before),
/// sealed in step 2 with the account binding. The scene of the tests that build
/// a profile the activation would write; it goes through the same staged creation
/// as the activation itself (`build_on_its_tier`).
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
) -> Result<(), ActivationError> {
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
    let (root_key, database_key) = draft_wraps(secrets).map_err(ActivationError::Step)?;
    let environment = crate::profile::environment::ProfileEnvironment::for_open();
    stage_profile(
        &content,
        (key_files, lock),
        environment.environment(),
        |_| {
            Ok(KeyFileTier::PasswordOnly(KeyFile {
                root_key,
                database_key,
            }))
        },
    )
    .map_err(activation_error_of)
}

/// Steps 2 to 4 through the staged creation: the staging database under the
/// draft's database key, `fill_staging`, the key file of the tier `begin` makes,
/// the rename.
fn stage_profile(
    content: &ProfileContent<'_>,
    (key_files, lock): (&KeyFiles<'_>, &mut ProfileLock),
    environment: &Environment,
    begin: impl FnOnce(&mut ProfileLock) -> Result<KeyFileTier<'_>, ProfileError>,
) -> Result<(), BuildFailure> {
    let key = content
        .secrets
        .database_key
        .as_ref()
        .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
    create_staged(
        key_files,
        lock,
        environment,
        |lock| begin(lock).map(|tier| (tier, key)),
        |database, _| fill_staging(database, content, environment.wall_clock()),
    )
    .map(|_| ())
    .map_err(|failure| match failure {
        StagedFailure::Begin(error) => BuildFailure::KeyProtection(error),
        StagedFailure::Staged(failed) => BuildFailure::Staged(failed),
    })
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

/// The draw of the rotation delay of a draft: the hedged draw over the draft's own root key, which
/// is not yet a profile's, so no `Vault` exists to draw through. It draws in the one registered
/// domain the profile's draw uses ([`ROTATION_DELAY_USE`]).
struct DraftDelayDraw<'a> {
    root_key: &'a RootKey,
    clock: &'a dyn Clock,
}

impl DelayDraw for DraftDelayDraw<'_> {
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError> {
        uniform_below(ROTATION_DELAY_USE, bound, self.root_key, self.clock)
    }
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
        (
            &DraftDelayDraw {
                root_key,
                clock: wall_clock,
            },
            wall_clock,
        ),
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
mod delay_draw_tests;
#[cfg(test)]
mod target_tests;
