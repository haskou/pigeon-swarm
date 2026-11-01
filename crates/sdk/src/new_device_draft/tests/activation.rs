// SPDX-License-Identifier: AGPL-3.0-only
//! Activation: the draft becomes a profile on disk, atomically, with a real
//! `SQLCipher` database, a real key file and the production Argon2id. Each
//! step that can fail has a test that names what is left (module
//! documentation of `activate`).

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, VerifiedDeviceList},
    },
    seed::Seed,
};
use pigeon_platform::{
    clock::SystemClock,
    key_files::{KeyFileTarget, SiblingFile, TargetRole},
    profile_lock::ProfileLock,
};
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem, KeyFiles, PlatformFiles},
};

use super::{Drafted, drafted, network, seed};
use crate::{
    kdf_slots::exclusive_memory_lock,
    mailbox_vault::MailboxVault,
    new_device_draft::{
        ActivationError,
        activate::{LinkedFacts, Ports},
        secrets::locked,
    },
    profile::{Profile, ProfileError, activation_records::ActivationRecords},
};

const PASSWORD: &str = "a password for the new device";

/// A profile of the account of [`seed`], on a device that is not the first.
pub(super) const DEVICE: u8 = 3;

/// The version of the listing that listed the device in these tests.
pub(super) const LISTED_VERSION: u64 = 4;

/// The sender device key hash of the device that sent the provisioning.
pub(super) const INITIATOR: [u8; 32] = [0x5A; 32];

pub(super) fn device(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

pub(super) fn database_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

/// `<db>.rootkey`, by the names of ADR 0008 section 2.10: the store hands
/// out the path of no key file (card PS-865). The test directories hold no
/// symlink, so the path as spelled is the canonical one.
pub(super) fn key_file_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".rootkey");
    name.into()
}

fn staging_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".creating");
    name.into()
}

/// The entries of `directory` without the lock sidecar `<db>.lock` that every
/// open of a profile leaves (card PS-730): it holds no data and is never
/// deleted.
pub(super) fn names(directory: &tempfile::TempDir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.rsplit('.').next() != Some("lock"))
        .collect();
    names.sort();
    names
}

pub(super) fn real_stat(path: &Path) -> io::Result<fs::Metadata> {
    fs::symlink_metadata(path)
}

/// The provisioning list (one existing device, listed under id 100) and the
/// activation list (that device and `key` listed at `device_id`) of the account
/// of `seed`, really signed. Leaked on purpose: the facts of a test borrow
/// them for the whole test and a few kilobytes are cheaper than a new owner
/// for every call site.
pub(super) fn baseline_lists(
    seed: &Seed,
    key: &DeviceAuthPublicKey,
    device_id: DeviceId,
) -> (&'static VerifiedDeviceList, &'static VerifiedDeviceList) {
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let existing = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let mut provisioned = DeviceSet::new();
    provisioned.add(device(100), existing).unwrap();
    let mut activated = provisioned.clone();
    activated.add(device_id, *key).unwrap();
    let verified = |version: u64, devices: &DeviceSet| {
        let bytes = crate::test_signing::device_list(&signer, version, devices).unwrap();
        let list = VerifiedDeviceList::verify(&bytes, signer.keys(), None).unwrap();
        &*Box::leak(Box::new(list))
    };
    (
        verified(LISTED_VERSION - 1, &provisioned),
        verified(LISTED_VERSION, &activated),
    )
}

/// The facts of a linking that listed the key of `drafted` at `device_id`.
pub(super) fn listed<'a>(
    drafted: &Drafted,
    seed: &'a Seed,
    device_id: DeviceId,
) -> LinkedFacts<'a> {
    let key = *drafted.draft.device_key();
    let (provisioning_list, activation_list) = baseline_lists(seed, &key, device_id);
    LinkedFacts {
        seed,
        device_id,
        offered_key: key,
        listed_key: Some(key),
        grants: &[],
        networks: &[],
        listed_version: LISTED_VERSION,
        provisioning_list,
        activation_list,
        initiator: INITIATOR,
        total_grants: 0,
    }
}

/// Activates `drafted` over the given facts, with the real file system.
pub(super) fn activate_facts(
    drafted: &Drafted,
    facts: &LinkedFacts<'_>,
    database: &Path,
) -> Result<Profile, ActivationError> {
    let _slot = exclusive_memory_lock();
    drafted.drafter.activate_in(
        facts,
        database,
        &Ports {
            files: &PlatformFiles,
            stat: &real_stat,
        },
    )
}

/// Activates `drafted` as the linking listed it, over the given ports.
pub(super) fn activate_through(
    drafted: &Drafted,
    database: &Path,
    ports: &Ports<'_>,
) -> Result<Profile, ActivationError> {
    let seed = seed();
    let _slot = exclusive_memory_lock();
    drafted
        .drafter
        .activate_in(&listed(drafted, &seed, device(DEVICE)), database, ports)
}

fn activate_with(
    drafted: &Drafted,
    database: &Path,
    files: &dyn FileSystem,
) -> Result<Profile, ActivationError> {
    activate_through(
        drafted,
        database,
        &Ports {
            files,
            stat: &real_stat,
        },
    )
}

pub(super) fn activate(drafted: &Drafted, database: &Path) -> Result<Profile, ActivationError> {
    activate_with(drafted, database, &PlatformFiles)
}

pub(super) fn still_holds_everything(drafted: &Drafted) -> bool {
    let secrets = locked(&drafted.items);
    secrets.password.is_some()
        && secrets.root_key.is_some()
        && secrets.wrapped_root_key.is_some()
        && secrets.database_key.is_some()
        && secrets.wrapped_database_key.is_some()
        && secrets.device_key.is_some()
}

pub(super) fn holds_nothing(drafted: &Drafted) -> bool {
    let secrets = locked(&drafted.items);
    secrets.password.is_none()
        && secrets.root_key.is_none()
        && secrets.wrapped_root_key.is_none()
        && secrets.database_key.is_none()
        && secrets.wrapped_database_key.is_none()
        && secrets.device_key.is_none()
        && secrets.mailboxes.is_empty()
        && secrets.registrations.is_empty()
}

/// A draft with two mailboxes, one of them registered at a node.
fn with_mailboxes() -> Drafted {
    let drafted = drafted();
    let vault = drafted.draft.mailboxes();
    let public = vault.create(&network(b"public"), &SystemClock).unwrap();
    vault.create(&network(b"private"), &SystemClock).unwrap();
    vault.mark_registered(&public, "node-a").unwrap();
    drafted
}

/// A file system that fails one operation and passes the rest to the real one.
struct Failing {
    create_new: Option<io::ErrorKind>,
}

impl FileSystem for Failing {
    fn read_bounded(
        &self,
        path: &Path,
        max_len: usize,
    ) -> Result<Vec<u8>, pigeon_platform::key_files::ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        match self.create_new {
            Some(kind) => Err(io::Error::from(kind)),
            None => PlatformFiles.create_new_atomically(target, bytes),
        }
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

#[test]
fn nothing_is_on_disk_before_activation() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = with_mailboxes();
    let vault = drafted.draft.mailboxes();
    let mailbox = vault.load(&network(b"public")).unwrap().unwrap();
    vault.rotate(&mailbox, &SystemClock).unwrap();

    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn activation_opens_the_profile_of_the_draft() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let device_key = *drafted.draft.device_key();
    let registration_id = locked(&drafted.items).registration_id;
    let public_id = drafted
        .draft
        .mailboxes()
        .load(&network(b"public"))
        .unwrap()
        .unwrap()
        .mailbox_id();

    let profile = activate(&drafted, &database).unwrap();

    assert_eq!(profile.device_id(), device(DEVICE));
    assert_eq!(profile.device().registration_id(), registration_id);
    assert_eq!(
        profile.device().auth_key().public_key().unwrap(),
        device_key
    );
    let loaded = profile.load(&network(b"public")).unwrap().unwrap();
    assert_eq!(loaded.mailbox_id(), public_id);
    assert!(profile.load(&network(b"private")).unwrap().is_some());
}

/// PS-826, spec section 3.4 invariant 2: step 2 seals the seed with the
/// account binding, so a crash after the rename (step 4) and before the open of
/// step 5 leaves a profile that opens with the password alone.
#[test]
fn a_crash_after_the_rename_leaves_a_profile_that_opens_with_the_password_alone() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let seed = seed();
    let facts = listed(&drafted, &seed, device(DEVICE));
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 0, 0);
    {
        let secrets = locked(&drafted.items);
        let key_files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        crate::new_device_draft::stage::build(
            &secrets,
            &database,
            (facts.device_id, facts.seed),
            (facts.grants, &records),
            (facts.provisioning_list, facts.activation_list),
            (&key_files, &mut lock),
        )
        .unwrap();
    }

    let profile = {
        let _slot = exclusive_memory_lock();
        Profile::open(&database, PASSWORD.as_bytes()).unwrap()
    };

    assert_eq!(profile.device_id(), device(DEVICE));
    let account = profile.stored_account().unwrap();
    let expected = AccountId::of(&seed.identity().unwrap().public_key().unwrap());
    assert_eq!(account.account_id().unwrap(), expected);
}

#[test]
fn an_activated_profile_reopens_with_the_password_alone() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    drop(activate(&drafted, &database).unwrap());

    let reopened = {
        let _slot = exclusive_memory_lock();
        Profile::open(&database, PASSWORD.as_bytes()).unwrap()
    };

    assert_eq!(reopened.device_id(), device(DEVICE));
    let expected = AccountId::of(&seed().identity().unwrap().public_key().unwrap());
    assert_eq!(
        reopened.stored_account().unwrap().account_id().unwrap(),
        expected
    );
}

#[test]
fn activation_keeps_the_registration_of_a_mailbox() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = with_mailboxes();

    let profile = activate(&drafted, &database_path(&directory)).unwrap();

    let public = profile.load(&network(b"public")).unwrap().unwrap();
    let private = profile.load(&network(b"private")).unwrap().unwrap();
    assert_eq!(
        profile.registered_version(&public, "node-a").unwrap(),
        Some(1)
    );
    assert_eq!(
        profile.registered_version(&private, "node-a").unwrap(),
        None
    );
}

/// Activation writes the record under `profile::device_id::RECORD_NAME` (one
/// constant, no copy); this reopen is what proves `Profile` reads it back.
#[test]
fn the_device_id_is_stored_where_the_profile_reads_it() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    drop(activate(&drafted, &database).unwrap());

    let _slot = exclusive_memory_lock();
    let same = Profile::open_or_create_as_device(
        &database,
        PASSWORD.as_bytes(),
        super::SEED_TEXT,
        device(DEVICE),
    )
    .unwrap();
    let kept_id = same.device_id();
    drop(same);
    let other = Profile::open_or_create_as_device(
        &database,
        PASSWORD.as_bytes(),
        super::SEED_TEXT,
        device(DEVICE - 1),
    );

    assert_eq!(kept_id, device(DEVICE));
    assert!(matches!(other, Err(ProfileError::DeviceIdMismatch)));
}

#[test]
fn activation_leaves_the_database_and_its_key_file_and_nothing_else() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();

    drop(activate(&drafted, &database).unwrap());

    let mut expected = vec![
        database.file_name().unwrap().to_string_lossy().into_owned(),
        key_file_path(&database)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    ];
    expected.sort();
    assert_eq!(names(&directory), expected);
}

#[test]
fn the_draft_is_erased_once_activation_succeeded() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = with_mailboxes();

    drop(activate(&drafted, &database_path(&directory)).unwrap());

    assert!(holds_nothing(&drafted));
}

#[test]
fn a_second_activation_has_nothing_to_activate() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    drop(activate(&drafted, &database_path(&directory)).unwrap());

    let again = activate(&drafted, &directory.path().join("other.db"));

    assert!(matches!(again, Err(ActivationError::Erased)));
}

#[test]
fn an_erased_draft_is_not_activated() {
    let directory = tempfile::tempdir().unwrap();
    let mut drafted = drafted();
    drafted.draft.erase();

    let result = activate(&drafted, &database_path(&directory));

    assert!(matches!(result, Err(ActivationError::Erased)));
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_drafter_with_no_draft_has_nothing_to_activate() {
    let directory = tempfile::tempdir().unwrap();
    let drafter = super::drafter();
    let seed = seed();
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let (provisioning_list, activation_list) = baseline_lists(&seed, &key, device(DEVICE));
    let facts = LinkedFacts {
        seed: &seed,
        device_id: device(DEVICE),
        offered_key: key,
        listed_key: Some(key),
        grants: &[],
        networks: &[],
        listed_version: LISTED_VERSION,
        provisioning_list,
        activation_list,
        initiator: INITIATOR,
        total_grants: 0,
    };

    let result = drafter.activate_in(
        &facts,
        &database_path(&directory),
        &Ports {
            files: &PlatformFiles,
            stat: &real_stat,
        },
    );

    assert!(matches!(result, Err(ActivationError::Erased)));
}

#[test]
fn a_seed_of_another_account_is_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    let other_text = format!("{}abcd", "0123456789".repeat(6));
    let other = Seed::from_provisioning(other_text.as_bytes()).unwrap();

    let result = drafted.drafter.activate_in(
        &listed(&drafted, &other, device(DEVICE)),
        &database_path(&directory),
        &Ports {
            files: &PlatformFiles,
            stat: &real_stat,
        },
    );

    assert!(matches!(result, Err(ActivationError::SeedMismatch)));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
}

#[test]
fn a_profile_at_the_path_is_refused_and_left_alone() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    fs::write(&database, b"the database of someone else").unwrap();
    fs::write(key_file_path(&database), b"their key file").unwrap();
    let drafted = drafted();

    let result = activate(&drafted, &database);

    assert!(matches!(result, Err(ActivationError::AlreadyExists)));
    assert_eq!(
        fs::read(&database).unwrap(),
        b"the database of someone else"
    );
    assert_eq!(
        fs::read(key_file_path(&database)).unwrap(),
        b"their key file"
    );
    assert!(still_holds_everything(&drafted));
}

#[test]
fn the_leftovers_of_an_earlier_attempt_are_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    fs::write(key_file_path(&database), b"a key file with no database").unwrap();
    fs::write(staging_path(&database), b"a half-written database").unwrap();
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok());
    assert_eq!(names(&directory).len(), 2);
}

#[test]
fn a_staging_name_that_cannot_be_removed_stops_before_anything_is_made() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    fs::create_dir(staging_path(&database)).unwrap();
    fs::write(staging_path(&database).join("inside"), b"x").unwrap();
    let drafted = drafted();

    let result = activate(&drafted, &database);

    assert!(matches!(result, Err(ActivationError::Leftover(_))));
    assert!(!database.exists());
    assert!(!key_file_path(&database).exists());
    assert!(still_holds_everything(&drafted));
}

#[test]
fn a_database_that_cannot_be_created_leaves_nothing_and_the_draft_intact() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("missing").join("profile.db");
    let drafted = drafted();

    let result = activate(&drafted, &database);

    assert!(matches!(result, Err(ActivationError::Step(_))));
    assert!(names(&directory).iter().all(|name| name == "missing"));
    assert!(still_holds_everything(&drafted));
}

/// Removes an item the staging step needs, activates, and checks the cleanup:
/// the error names the step, the directory is empty again, the draft is
/// intact.
fn failing_at(drafted: &Drafted, expected: fn(&StoreError) -> bool) {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);

    let result = activate(drafted, &database);

    match result {
        Err(ActivationError::Step(error)) => assert!(expected(&error), "{error:?}"),
        Err(other) => panic!("another error: {other:?}"),
        Ok(_) => panic!("activated"),
    }
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_root_key_that_is_gone_fails_the_staging_step_and_cleans_up() {
    let drafted = drafted();
    locked(&drafted.items).erase_root_key();

    failing_at(&drafted, |error| matches!(error, StoreError::NoProfile));

    assert!(locked(&drafted.items).device_key.is_some());
}

#[test]
fn a_device_key_that_is_gone_is_not_activated_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    locked(&drafted.items).erase_device_key();

    let result = activate(&drafted, &database_path(&directory));

    assert!(matches!(result, Err(ActivationError::Erased)));
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_mailbox_that_does_not_open_fails_the_mailbox_step_and_cleans_up() {
    let ours = drafted();
    let theirs = drafted();
    let public = network(b"public");
    theirs
        .draft
        .mailboxes()
        .create(&public, &SystemClock)
        .unwrap();
    let foreign = locked(&theirs.items).mailboxes.remove(&public).unwrap();
    locked(&ours.items).mailboxes.insert(public, foreign);

    failing_at(&ours, |error| {
        matches!(error, StoreError::MailboxKeyDoesNotOpen)
    });

    assert!(still_holds_everything(&ours));
}

#[test]
fn a_wrapped_root_key_that_is_gone_fails_the_key_file_step_and_cleans_up() {
    let drafted = drafted();
    locked(&drafted.items).wrapped_root_key = None;

    failing_at(&drafted, |error| matches!(error, StoreError::NoProfile));
}

#[test]
fn a_key_file_that_cannot_be_created_leaves_nothing_and_a_retry_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let failing = Failing {
        create_new: Some(io::ErrorKind::PermissionDenied),
    };

    let failed = activate_with(&drafted, &database, &failing);

    assert!(matches!(failed, Err(ActivationError::Step(_))));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
    assert!(activate(&drafted, &database).is_ok());
}

#[test]
fn losing_the_key_file_race_is_already_exists_and_leaves_no_staging_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let failing = Failing {
        create_new: Some(io::ErrorKind::AlreadyExists),
    };

    let result = activate_with(&drafted, &database, &failing);

    assert!(matches!(result, Err(ActivationError::AlreadyExists)));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
}

/// What the creator that wins the race for the key file has written.
const KEY_FILE_OF_THE_WINNER: &[u8] = b"the key file of the winner";

/// The real file system, except that another creator wins the race for the key
/// file: its file appears right before the exclusive create of this one, which
/// then finds it there.
struct AnotherCreatorWinsTheKeyFile;

impl FileSystem for AnotherCreatorWinsTheKeyFile {
    fn read_bounded(
        &self,
        path: &Path,
        max_len: usize,
    ) -> Result<Vec<u8>, pigeon_platform::key_files::ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            PlatformFiles.create_new_atomically(target, KEY_FILE_OF_THE_WINNER)?;
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// Finding E7 at the lost race (review SL-PS866 L4): the key file that is there
/// is the one of the winner, so the activation removes only its own staging
/// file; the cleanup of a creation that did not finish would remove the key
/// file of the winner.
#[test]
fn losing_the_key_file_race_leaves_the_key_file_of_the_winner() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();

    let result = activate_with(&drafted, &database, &AnotherCreatorWinsTheKeyFile);

    assert!(matches!(result, Err(ActivationError::AlreadyExists)));
    assert_eq!(
        fs::read(key_file_path(&database)).unwrap(),
        KEY_FILE_OF_THE_WINNER
    );
    assert_eq!(names(&directory), ["profile.db.rootkey"]);
    assert!(still_holds_everything(&drafted));
}

#[test]
fn a_rename_that_fails_removes_the_key_file_and_the_staging_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    // A directory at the database path that the stat does not see (it appears
    // between the stat and the rename): the rename onto it fails after the
    // staging database and the key file are made.
    fs::create_dir(&database).unwrap();
    let drafted = drafted();

    let result = activate_through(
        &drafted,
        &database,
        &Ports {
            files: &PlatformFiles,
            stat: &|_| Err(io::Error::from(io::ErrorKind::NotFound)),
        },
    );

    assert!(matches!(result, Err(ActivationError::Step(_))));
    assert_eq!(names(&directory), vec!["profile.db".to_owned()]);
    assert!(still_holds_everything(&drafted));
}
