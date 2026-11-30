// SPDX-License-Identifier: AGPL-3.0-only
//! The shared harness of the activation tests and the outcome of an
//! activation that succeeds or is refused before it writes: the draft becomes
//! a profile on disk, atomically, with a real `SQLCipher` database, a real key
//! file and the production Argon2id. Each step that can fail has a test that
//! names what is left (module documentation of `activate`): the leftovers in
//! `activation_listing`, the failing file system in `activation_failure_order`,
//! the lock in `activation_lock`.

use crate::profile::environment::DraftEnvironment;
use crate::profile::environment::kdf_cost_of_this_build;
use crate::test_files;
pub(super) use crate::test_seed::device_id as device;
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
    key_files::{KeyFileTarget, StagingPromotion},
    profile_lock::ProfileLock,
};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use super::{Drafted, drafted, seed};
use crate::test_file_system::FileOverrides;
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

use crate::test_seed::NEW_DEVICE_PASSWORD as PASSWORD;

/// A profile of the account of [`seed`], on a device that is not the first.
pub(super) const DEVICE: u8 = 3;

/// The version of the listing that listed the device in these tests.
pub(super) const LISTED_VERSION: u64 = 4;

/// The sender device key hash of the device that sent the provisioning.
pub(super) const INITIATOR: [u8; 32] = [0x5A; 32];

pub(super) fn database_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

/// `<db>.rootkey`, by the names of ADR 0008 section 2.10: the store hands
/// out the path of no key file. The test directories hold no
/// symlink, so the path as spelled is the canonical one.
pub(super) fn key_file_path(database: &Path) -> PathBuf {
    sibling(database, ".rootkey")
}

pub(super) fn staging_path(database: &Path) -> PathBuf {
    sibling(database, ".creating")
}

/// `<db><suffix>`, the name of a file beside the database by the names of ADR 0008 section 2.10.
pub(super) fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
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

pub(super) fn activate_with(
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
pub(super) fn with_mailboxes() -> Drafted {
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

impl FileOverrides for Failing {
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        match self.create_new {
            Some(kind) => Err(io::Error::from(kind)),
            None => PlatformFiles.create_new_atomically(target, bytes),
        }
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
pub(super) fn link_directory(target: &str, link: &Path) -> bool {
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
