// SPDX-License-Identifier: AGPL-3.0-only
//! Activation: the draft becomes a profile on disk, atomically, with a real
//! `SQLCipher` database, a real key file and the production Argon2id. Each
//! step that can fail has a test that names what is left (module
//! documentation of `activate`).

use crate::profile::environment::DraftEnvironment;
use crate::profile::environment::kdf_cost_of_this_build;
use crate::test_files;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use pigeon_core::account::seed_account_keys;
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
    key_files::{KeyFileTarget, SiblingFile, StagingPromotion, TargetRole},
    profile_lock::ProfileLock,
};
use pigeon_store::{
    error::{KeyFileError, MailboxError, StoreError},
    key_files::{FileSystem, KeyFiles, PlatformFiles},
};

use super::{Drafted, drafted, seed};
use crate::test_network::network;
use crate::{
    mailbox_vault::MailboxVault,
    new_device_draft::{
        ActivationError,
        activate::{LinkedFacts, Ports},
        kept_records,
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
/// out the path of no key file. The test directories hold no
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
/// open of a profile leaves: it holds no data and is never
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

/// The account id of `seed`, the one of both its identity keys.
pub(super) fn account_of(seed: &Seed) -> AccountId {
    *seed_account_keys(seed).unwrap().account_id()
}

/// The signed records of the account of a seed that an activation reads: the
/// provisioning list (one existing device, listed under id 100) and the
/// activation list (that device and `key` listed at the device id), with the
/// bytes each was verified from, and the `IdentityDoc` of the provisioning
/// frame. All really signed. Leaked on purpose: the facts of a test borrow them
/// for the whole test and a few kilobytes are cheaper than a new owner for every
/// call site.
pub(super) struct BaselineRecords {
    pub(super) provisioning_list: &'static VerifiedDeviceList,
    pub(super) activation_list: &'static VerifiedDeviceList,
    pub(super) identity_doc_bytes: &'static [u8],
    pub(super) activation_list_bytes: &'static [u8],
}

/// Signs `version` of the list of `devices` for the account of `signer`; leaks
/// the verified list and its bytes.
pub(super) fn leaked_list(
    signer: &RecordSigner<'_>,
    version: u64,
    devices: &DeviceSet,
) -> (&'static VerifiedDeviceList, &'static [u8]) {
    let bytes: &'static [u8] = Box::leak(
        crate::test_signing::device_list(signer, version, devices)
            .unwrap()
            .into(),
    );
    let list = VerifiedDeviceList::verify(bytes, signer.keys(), None).unwrap();
    (&*Box::leak(Box::new(list)), bytes)
}

/// The `IdentityDoc` of the account of `signer`, version 1, listing the
/// network `public`; leaked.
pub(super) fn leaked_identity_doc(signer: &RecordSigner<'_>) -> &'static [u8] {
    let bytes = signer
        .identity_doc(1, vec![network(b"public")], None)
        .unwrap();
    Box::leak(bytes.into())
}

pub(super) fn baseline_lists(
    seed: &Seed,
    key: &DeviceAuthPublicKey,
    device_id: DeviceId,
) -> BaselineRecords {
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
    let (provisioning_list, _) = leaked_list(&signer, LISTED_VERSION - 1, &provisioned);
    let (activation_list, activation_list_bytes) = leaked_list(&signer, LISTED_VERSION, &activated);
    BaselineRecords {
        provisioning_list,
        activation_list,
        identity_doc_bytes: leaked_identity_doc(&signer),
        activation_list_bytes,
    }
}

/// The facts of a linking that listed the key of `drafted` at `device_id`.
pub(super) fn listed<'a>(
    drafted: &Drafted,
    seed: &'a Seed,
    device_id: DeviceId,
) -> LinkedFacts<'a> {
    let key = *drafted.draft.device_key();
    let records = baseline_lists(seed, &key, device_id);
    LinkedFacts {
        seed,
        device_id,
        offered_key: key,
        listed_key: Some(key),
        grants: &[],
        correspondents: &[],
        networks: &[],
        listed_version: LISTED_VERSION,
        provisioning_list: records.provisioning_list,
        activation_list: records.activation_list,
        identity_doc_bytes: records.identity_doc_bytes,
        activation_list_bytes: records.activation_list_bytes,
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

/// What the promotion of the staging database does on [`Failing`].
#[derive(Clone, Copy)]
pub(super) enum Promotion {
    /// The real promotion.
    Real,
    /// Fails with the kind given before anything is renamed.
    FailsBefore(io::ErrorKind),
    /// Renames through the real port, then fails as a failed sync of the
    /// directory would.
    FailsAfterTheRename,
}

/// A file system that fails one operation and passes the rest to the real one.
pub(super) struct Failing {
    pub(super) create_new: Option<io::ErrorKind>,
    pub(super) promote: Promotion,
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

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        match self.promote {
            Promotion::Real => PlatformFiles.promote_staging(promotion),
            Promotion::FailsBefore(kind) => Err(io::Error::from(kind)),
            Promotion::FailsAfterTheRename => {
                PlatformFiles.promote_staging(promotion)?;
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            }
        }
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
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

/// Spec section 3.4 invariant 2: step 2 seals the seed with the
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
    let own_records = kept_records::verify(&account_of(&seed), &facts).unwrap();
    {
        let secrets = locked(&drafted.items);
        let key_files =
            KeyFiles::with_kdf_cost(&database, &PlatformFiles, kdf_cost_of_this_build()).unwrap();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        crate::new_device_draft::stage::build(
            &secrets,
            (facts.device_id, facts.seed),
            (facts.grants, facts.correspondents, &records),
            (
                (facts.provisioning_list, facts.activation_list),
                &own_records,
            ),
            (&key_files, &mut lock),
        )
        .unwrap();
    }

    let profile = {
        Profile::open_existing_in(
            &database,
            PASSWORD.as_bytes(),
            &DraftEnvironment::for_open(),
        )
        .unwrap()
    };

    assert_eq!(profile.device_id(), device(DEVICE));
    let account = profile.stored_account().unwrap();
    let expected = *seed_account_keys(&seed).unwrap().account_id();
    assert_eq!(account.account_id().unwrap(), expected);
}

#[test]
fn an_activated_profile_reopens_with_the_password_alone() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    drop(activate(&drafted, &database).unwrap());

    let reopened = {
        Profile::open_existing_in(
            &database,
            PASSWORD.as_bytes(),
            &DraftEnvironment::for_open(),
        )
        .unwrap()
    };

    assert_eq!(reopened.device_id(), device(DEVICE));
    let expected = *seed_account_keys(&seed()).unwrap().account_id();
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

    let same = Profile::open_or_create_as_device_in(
        &database,
        PASSWORD.as_bytes(),
        super::SEED_TEXT,
        device(DEVICE),
        &DraftEnvironment::for_open(),
    )
    .unwrap();
    let kept_id = same.device_id();
    drop(same);
    let other = Profile::open_or_create_as_device_in(
        &database,
        PASSWORD.as_bytes(),
        super::SEED_TEXT,
        device(DEVICE - 1),
        &DraftEnvironment::for_open(),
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
    let records = baseline_lists(&seed, &key, device(DEVICE));
    let facts = LinkedFacts {
        seed: &seed,
        device_id: device(DEVICE),
        offered_key: key,
        listed_key: Some(key),
        grants: &[],
        correspondents: &[],
        networks: &[],
        listed_version: LISTED_VERSION,
        provisioning_list: records.provisioning_list,
        activation_list: records.activation_list,
        identity_doc_bytes: records.identity_doc_bytes,
        activation_list_bytes: records.activation_list_bytes,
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
    let other = crate::test_seed::from_provisioning(other_text.as_bytes()).unwrap();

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
    test_files::write(&database, b"the database of someone else").unwrap();
    test_files::write(key_file_path(&database), b"their key file").unwrap();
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

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2); `false` where the system
/// has no `ln`.
fn link_directory(target: &str, link: &Path) -> bool {
    match std::process::Command::new("ln")
        .arg("-s")
        .arg(target)
        .arg(link)
        .status()
    {
        Ok(status) => {
            assert!(status.success(), "ln -s failed: {status}");
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => panic!("ln -s could not run: {error}"),
    }
}

/// The staging database is created by the store from the canonical database, so an activation
/// through a linked directory ends with the profile in the real directory and no staging file.
#[test]
fn an_activation_through_a_linked_directory_ends_at_the_canonical_database() {
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    test_files::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    if !link_directory("real", &link) {
        return;
    }
    let drafted = drafted();

    let profile = activate(&drafted, &link.join("profile.db"));

    assert!(profile.is_ok());
    let mut entries: Vec<String> = fs::read_dir(&real)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        ["profile.db", "profile.db.lock", "profile.db.rootkey"]
    );
}

#[test]
fn the_leftovers_of_an_earlier_attempt_are_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    test_files::write(key_file_path(&database), b"a key file with no database").unwrap();
    test_files::write(staging_path(&database), b"a half-written database").unwrap();
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok());
    assert_eq!(names(&directory).len(), 2);
}

#[test]
fn a_staging_name_that_cannot_be_removed_stops_before_anything_is_made() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    test_files::create_dir(staging_path(&database)).unwrap();
    test_files::write(staging_path(&database).join("inside"), b"x").unwrap();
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

    failing_at(&drafted, |error| {
        matches!(error, StoreError::KeyFile(KeyFileError::NoProfile))
    });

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
        matches!(
            error,
            StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
        )
    });

    assert!(still_holds_everything(&ours));
}

#[test]
fn a_wrapped_root_key_that_is_gone_fails_the_key_file_step_and_cleans_up() {
    let drafted = drafted();
    locked(&drafted.items).wrapped_root_key = None;

    failing_at(&drafted, |error| {
        matches!(error, StoreError::KeyFile(KeyFileError::NoProfile))
    });
}

#[test]
fn a_key_file_that_cannot_be_created_leaves_nothing_and_a_retry_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let failing = Failing {
        create_new: Some(io::ErrorKind::PermissionDenied),
        promote: Promotion::Real,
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
        promote: Promotion::Real,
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

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// At the lost race: the key file that is there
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
    test_files::create_dir(&database).unwrap();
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

// ---- the promotion is the last step, and durable ----

/// Case 16: a promotion that fails before the rename fails the activation with
/// no profile and no file left; the same draft then activates on the real
/// files, so the state of a complete staging file and a key file with no
/// database is never left behind.
#[test]
fn an_activation_whose_promotion_fails_returns_no_profile_and_leaves_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let failing = Failing {
        create_new: None,
        promote: Promotion::FailsBefore(io::ErrorKind::PermissionDenied),
    };

    let failed = activate_with(&drafted, &database, &failing);

    assert!(
        matches!(
            failed,
            Err(ActivationError::Step(StoreError::Io(
                io::ErrorKind::PermissionDenied
            )))
        ),
        "{:?}",
        failed.err()
    );
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
    let profile = activate(&drafted, &database).unwrap();
    assert_eq!(profile.device_id(), device(DEVICE));
}

/// Case 17 (mutant M14: the result of the promotion dropped): a sync that
/// fails after the rename fails the activation, the database and its key file
/// stay (the cleanup refuses to remove the key file of a database), the draft
/// is intact, and the profile opens with the password; a second activation at
/// the path finds the profile there.
#[test]
fn an_activation_whose_directory_sync_fails_returns_no_profile_and_the_profile_opens_with_the_password()
 {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let failing = Failing {
        create_new: None,
        promote: Promotion::FailsAfterTheRename,
    };

    let failed = activate_with(&drafted, &database, &failing);

    assert!(
        matches!(
            failed,
            Err(ActivationError::Leftover(StoreError::Io(
                io::ErrorKind::InvalidInput
            )))
        ),
        "{:?}",
        failed.err()
    );
    assert_eq!(names(&directory), ["profile.db", "profile.db.rootkey"]);
    assert!(still_holds_everything(&drafted));
    let opened = {
        Profile::open_existing_in(
            &database,
            PASSWORD.as_bytes(),
            &DraftEnvironment::for_open(),
        )
        .unwrap()
    };
    assert_eq!(opened.device_id(), device(DEVICE));
    drop(opened);
    assert!(matches!(
        activate(&drafted, &database),
        Err(ActivationError::AlreadyExists)
    ));
}

/// A step of the activation that [`RecordingOrder`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// The exclusive create of the key file.
    KeyFileCreated,
    /// The promotion of the staging database.
    Promoted,
}

/// The real file system that records the create of the key file and the
/// promotion, in order, and at the promotion whether the activation still
/// holds the draft. The activation holds the lock of the draft from its checks
/// to the erase (`activate_in`), so the double cannot read the draft there
/// without a deadlock; a lock that is still held at the promotion is the draft
/// not yet erased, since the erase runs under that same lock after the last
/// write.
struct RecordingOrder<'drafted> {
    drafted: &'drafted Drafted,
    recorded: std::cell::RefCell<Vec<Recorded>>,
    draft_held_at_the_promotion: std::cell::Cell<Option<bool>>,
}

impl<'drafted> RecordingOrder<'drafted> {
    fn of(drafted: &'drafted Drafted) -> Self {
        Self {
            drafted,
            recorded: std::cell::RefCell::new(Vec::new()),
            draft_held_at_the_promotion: std::cell::Cell::new(None),
        }
    }
}

impl FileSystem for RecordingOrder<'_> {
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
            self.recorded.borrow_mut().push(Recorded::KeyFileCreated);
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

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.recorded.borrow_mut().push(Recorded::Promoted);
        let held = matches!(
            self.drafted.items.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        self.draft_held_at_the_promotion.set(Some(held));
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// Case 18: the activation promotes once, while it still holds the draft, and
/// erases the draft only after that.
#[test]
fn an_activation_promotes_once_and_only_then_erases_the_draft() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let recording = RecordingOrder::of(&drafted);

    activate_with(&drafted, &database, &recording).unwrap();

    let promotions = recording
        .recorded
        .borrow()
        .iter()
        .filter(|step| **step == Recorded::Promoted)
        .count();
    assert_eq!(promotions, 1);
    assert_eq!(recording.draft_held_at_the_promotion.get(), Some(true));
    assert!(holds_nothing(&drafted));
}

/// Case 19 (mutant M11: the promotion before the key file): the key file is
/// created before the staging database is promoted, so a power loss between
/// the two leaves no database without a key file.
#[test]
fn an_activation_creates_the_key_file_before_it_promotes_the_staging_database() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let recording = RecordingOrder::of(&drafted);

    activate_with(&drafted, &database, &recording).unwrap();

    assert_eq!(
        *recording.recorded.borrow(),
        [Recorded::KeyFileCreated, Recorded::Promoted]
    );
}

// ---- a T1 locator left at the path ----

/// The name of the T1 item of these tests: printable text, so a warning that
/// showed it would be caught as text.
const T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// `<db><suffix>`: the store hands out the path of no sibling file.
fn sibling_path(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Leaves a canonical locator of kind `0x10` naming [`T1_NAME`] at the path of
/// `database`, as an earlier T1 creation that crashed before its key file
/// would.
fn plant_a_stale_t1_locator(database: &Path) -> PathBuf {
    let locator = sibling_path(database, ".locator-10");
    test_files::write(&locator, [&[1, 0x10][..], T1_NAME].concat()).unwrap();
    locator
}

/// An attempt list with eight entries of origin `0x01`, the most it holds.
fn full_attempt_list() -> Vec<u8> {
    let mut list = vec![1, 8];
    for byte in 1..=8 {
        list.extend_from_slice(&[1, 0, 24]);
        list.extend_from_slice(&[byte; 24]);
    }
    list
}

/// S10: the first clear lists the name of a stale T1 locator with origin `0x02`
/// before it removes the locator, and the activation goes on.
#[test]
fn an_activation_over_a_stale_t1_locator_lists_it_and_activates() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let locator = plant_a_stale_t1_locator(&database);
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok(), "{:?}", profile.err());
    assert!(!locator.exists(), "the stale locator is gone");
    let listed = [&[1, 1, 2, 0, 48][..], T1_NAME].concat();
    assert_eq!(
        fs::read(sibling_path(&database, ".t1-attempts")).unwrap(),
        listed
    );
}

/// S11, mutant q28: a stale name that cannot be listed (the list is full or
/// malformed) keeps its locator, and the activation still goes on: the list is
/// left as it was.
#[test]
fn an_activation_whose_stale_name_cannot_be_listed_still_activates_and_keeps_the_locator() {
    for list in [full_attempt_list(), vec![9, 0]] {
        let directory = tempfile::tempdir().unwrap();
        let database = database_path(&directory);
        let locator = plant_a_stale_t1_locator(&database);
        let list_path = sibling_path(&database, ".t1-attempts");
        test_files::write(&list_path, &list).unwrap();
        let drafted = drafted();

        let profile = activate(&drafted, &database);

        assert!(profile.is_ok(), "{:?}", profile.err());
        assert_eq!(
            fs::read(&locator).unwrap(),
            [&[1, 0x10][..], T1_NAME].concat()
        );
        assert_eq!(fs::read(&list_path).unwrap(), list);
    }
}

/// S12, mutant q28: a T1 locator that names no usable item is kept and not
/// listed, and the activation still goes on.
#[test]
fn an_activation_over_an_unusable_t1_locator_still_activates_and_keeps_it() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let locator = sibling_path(&database, ".locator-10");
    test_files::write(&locator, b"left by a crash").unwrap();
    let drafted = drafted();

    let profile = activate(&drafted, &database);

    assert!(profile.is_ok(), "{:?}", profile.err());
    assert_eq!(fs::read(&locator).unwrap(), b"left by a crash");
    assert!(!sibling_path(&database, ".t1-attempts").exists());
}

/// The real file system, except that the staging database cannot be removed.
struct StagingStays;

impl FileSystem for StagingStays {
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
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::Staging) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// S13, mutant q29: a file that the first clear cannot remove is still
/// `Leftover`, with its own error, and nothing of the draft is spent. The rest
/// of the clear still ran (the locators go once
/// the key file went, here absent), so the stale T1 name is listed and its
/// locator is gone.
#[test]
fn a_file_failure_in_the_first_clear_is_still_leftover() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let locator = plant_a_stale_t1_locator(&database);
    let drafted = drafted();

    let result = activate_with(&drafted, &database, &StagingStays);

    assert!(
        matches!(
            result,
            Err(ActivationError::Leftover(StoreError::Io(
                io::ErrorKind::PermissionDenied
            )))
        ),
        "{:?}",
        result.err()
    );
    assert!(!database.exists());
    assert!(still_holds_everything(&drafted));
    assert!(
        !locator.exists(),
        "the stale locator went after its listing"
    );
    let listed = [&[1, 1, 2, 0, 48][..], T1_NAME].concat();
    assert_eq!(
        fs::read(sibling_path(&database, ".t1-attempts")).unwrap(),
        listed
    );
}
