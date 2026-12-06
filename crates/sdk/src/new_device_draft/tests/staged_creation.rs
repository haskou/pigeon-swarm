// SPDX-License-Identifier: AGPL-3.0-only
//! The activation of a linked device on T1 through the one staged creation
//! (`key_protection::staged`): what the new-device caller owns of it. A success; the same
//! success on T2; the records of the draft that cannot be written; and the mapping of a
//! failed creation to `ActivationError::WrittenUnsynced` and `ActivationError::Leftover`.
//! The failure scenarios of the creation itself are proved once in
//! `profile::key_protection::staged::tests`; the same mappings on T2 are proved in
//! `activation`.

use crate::identifiers::DeviceId as SdkDeviceId;
use std::{
    io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_platform::{
    key_files::{KeyFileTarget, SiblingFile, StagingPromotion, TargetRole},
    keystore::Availability,
};
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem, PlatformFiles},
};

use super::{
    Drafted, PASSWORD,
    activation::{DEVICE, Failing, Promotion, database_path, device, holds_nothing, names},
    key_protection::{activate_on, drafted_on},
};
use crate::{
    error::StoreCause,
    new_device_draft::{ActivationError, secrets::locked},
    profile::{
        KeyProtection, Profile,
        environment::ProfileEnvironment,
        test_environment::{CountingKeyStore, Script, with_key_store},
    },
    test_file_system::{FileOverrides, Forwarding},
};

/// Whether the file `name` of the directory belongs to the creation: the
/// database, its key file or its staging files. The attempt list and a T1
/// locator are the clean-up's, not the creation's.
fn is_of_the_creation(name: &str) -> bool {
    name == "profile.db"
        || name.ends_with(".rootkey")
        || name.ends_with(".creating")
        || name.ends_with(".creating-journal")
}

fn of_the_creation(directory: &tempfile::TempDir) -> Vec<String> {
    names(directory)
        .into_iter()
        .filter(|name| is_of_the_creation(name))
        .collect()
}

fn assert_nothing_of_the_creation_is_left(directory: &tempfile::TempDir) {
    assert_eq!(of_the_creation(directory), Vec::<String>::new());
}

/// A T1 activation of a fresh draft over `files` at a fresh path. The draft comes
/// back with the result: the caller keeps it until its assertions are done, so
/// what they see is what the activation left, before any wipe of the draft clears
/// a leftover (ADR 0025 R19).
fn activate_on_t1(
    files: &dyn FileSystem,
) -> (
    tempfile::TempDir,
    CountingKeyStore,
    Result<Profile, ActivationError>,
    Drafted,
) {
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);
    let activated = activate_on(&store, &drafted, &database_path(&directory), files);
    (directory, store, activated, drafted)
}

#[test]
fn a_t1_activation_that_succeeds_leaves_the_database_beside_a_t1_key_file() {
    let (directory, store, activated, _drafted) = activate_on_t1(&PlatformFiles);

    let profile = activated.unwrap();

    assert_eq!(profile.key_protection().unwrap(), KeyProtection::OsKeychain);
    drop(profile);
    assert_eq!(
        of_the_creation(&directory),
        ["profile.db", "profile.db.rootkey"]
    );
    assert_eq!(store.item_names().len(), 1, "the one item of the key file");
}

#[test]
fn the_selection_without_a_store_is_t2_and_the_staged_creation_is_the_same() {
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    let drafted = drafted_on(&store);

    let activated = activate_on(&store, &drafted, &database_path(&directory), &PlatformFiles);

    assert_eq!(
        activated.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
}

#[test]
fn a_t1_activation_whose_records_cannot_be_written_removes_the_staging_database() {
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);
    locked(&drafted.items).erase_root_key();

    let failed = activate_on(&store, &drafted, &database_path(&directory), &PlatformFiles);

    assert!(
        matches!(failed, Err(ActivationError::Step(_))),
        "{:?}",
        failed.err()
    );
    assert_nothing_of_the_creation_is_left(&directory);
}

/// ADR 0025 R19 on T1: the profile of a listed device is renamed into place with its key file,
/// the activation is `WrittenUnsynced` and erases the draft, and the profile opens.
#[test]
fn a_t1_promotion_whose_sync_fails_after_the_rename_is_written_unsynced_and_keeps_the_profile() {
    let failing = Forwarding(Failing {
        create_new: None,
        promote: Promotion::FailsAfterTheRename,
    });
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);

    let activated = activate_on(&store, &drafted, &database_path(&directory), &failing);

    assert!(
        matches!(
            activated,
            Err(ActivationError::WrittenUnsynced(StoreCause(
                StoreError::Io(io::ErrorKind::InvalidInput)
            )))
        ),
        "{:?}",
        activated.err()
    );
    assert!(holds_nothing(&drafted));
    assert_eq!(
        of_the_creation(&directory),
        ["profile.db", "profile.db.rootkey"]
    );
    let opened = open_with_the_password(&store, &database_path(&directory));
    assert_eq!(opened.device_id(), SdkDeviceId::from_crypto(device(DEVICE)));
    assert_eq!(opened.key_protection().unwrap(), KeyProtection::OsKeychain);
}

/// Opens the profile at `database` with the password of the drafter.
fn open_with_the_password(store: &CountingKeyStore, database: &Path) -> Profile {
    with_key_store(store, || {
        Profile::open_existing_in(
            database,
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open(),
        )
    })
    .unwrap()
}

/// When the staging database of an activation goes busy: from then on its removal
/// fails, so the undoing of the failure leaves it behind.
#[derive(Clone, Copy)]
enum Busy {
    /// From the moment another creator wins the race for the key file.
    AfterTheKeyFileRace,
    /// From the moment the promotion fails before the rename.
    AfterTheFailedPromotion,
}

/// The real file system, except for the failure of `when` and the staging database
/// that cannot be removed afterwards.
struct StagingGoesBusy {
    when: Busy,
    busy: AtomicBool,
}

impl StagingGoesBusy {
    fn after(when: Busy) -> Forwarding<Self> {
        Forwarding(Self {
            when,
            busy: AtomicBool::new(false),
        })
    }
}

impl FileOverrides for StagingGoesBusy {
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile)
            && matches!(self.when, Busy::AfterTheKeyFileRace)
        {
            self.busy.store(true, Ordering::SeqCst);
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::Staging)
            && self.busy.load(Ordering::SeqCst)
        {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        if matches!(self.when, Busy::AfterTheFailedPromotion) {
            self.busy.store(true, Ordering::SeqCst);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        PlatformFiles.promote_staging(promotion)
    }
}

/// Another creator's key file is theirs and is never touched, but this creation's own
/// staging database that cannot be removed is no silent success: the error is a
/// leftover, with the error of the removal, and the staging file stays for the next
/// activation at the path.
#[test]
fn a_lost_key_file_race_whose_staging_database_cannot_be_removed_is_a_leftover() {
    let files = StagingGoesBusy::after(Busy::AfterTheKeyFileRace);

    let (directory, _store, activated, _drafted) = activate_on_t1(&files);

    assert!(
        matches!(
            activated,
            Err(ActivationError::Leftover(StoreCause(StoreError::Io(
                io::ErrorKind::ResourceBusy
            ))))
        ),
        "{:?}",
        activated.err()
    );
    assert!(staging_file_is_left(&directory));
}

/// A step that failed and whose staging database cannot be removed is a leftover
/// that carries the error of the step that failed, not the one of the removal.
#[test]
fn a_failed_promotion_whose_staging_database_cannot_be_removed_is_a_leftover_with_its_own_error() {
    let files = StagingGoesBusy::after(Busy::AfterTheFailedPromotion);

    let (directory, _store, activated, _drafted) = activate_on_t1(&files);

    assert!(
        matches!(
            activated,
            Err(ActivationError::Leftover(StoreCause(StoreError::Io(
                io::ErrorKind::PermissionDenied
            ))))
        ),
        "{:?}",
        activated.err()
    );
    assert!(staging_file_is_left(&directory));
    assert!(
        !names(&directory)
            .iter()
            .any(|name| name.ends_with(".rootkey")),
        "the clearing took the key file before it met the staging database"
    );
}

fn staging_file_is_left(directory: &tempfile::TempDir) -> bool {
    names(directory)
        .iter()
        .any(|name| name == "profile.db.creating")
}
