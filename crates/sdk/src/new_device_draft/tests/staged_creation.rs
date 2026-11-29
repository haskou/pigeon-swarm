// SPDX-License-Identifier: AGPL-3.0-only
//! The activation of a linked device on T1 through the one staged creation
//! (`key_protection::staged`): one test per step that can fail proves what the
//! undoing leaves at the path and which `ActivationError` comes back. The same
//! steps on T2 are proved in `activation`; a promotion that fails before the
//! rename and a clearing that fails are proved on T1 in `key_protection`.

use std::{
    io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_platform::{
    key_files::{
        KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile,
        StagingPromotion, TargetRole,
    },
    keystore::{Availability, KeyLocator, PreparedLocator},
};
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem, PlatformFiles, SupersededName},
};

use super::{
    Drafted,
    activation::{DEVICE, Failing, Promotion, database_path, device, holds_nothing, names},
    key_protection::{activate_on, drafted_on},
};
use crate::{
    new_device_draft::{ActivationError, secrets::locked},
    profile::{
        FirstRunChoice, KeyProtection, Profile,
        environment::DraftEnvironment,
        test_environment::{CountingKeyStore, Script, with_key_store},
    },
};

/// The password the drafter of `super::drafter` sets.
const PASSWORD: &str = "a password for the new device";

/// Whether the file `name` of the directory belongs to the creation: the
/// database, its key file or its staging files. The attempt list and a T1
/// locator are the clean-up's, not the creation's.
fn is_of_the_creation(name: &str) -> bool {
    name == "profile.db"
        || name.ends_with(".rootkey")
        || name.ends_with(".creating")
        || name.ends_with(".creating-journal")
}

fn assert_nothing_of_the_creation_is_left(directory: &tempfile::TempDir) {
    let left: Vec<String> = names(directory)
        .into_iter()
        .filter(|name| is_of_the_creation(name))
        .collect();
    assert_eq!(left, Vec::<String>::new());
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
    let activated = activate_on(
        &store,
        &drafted,
        &database_path(&directory),
        files,
        FirstRunChoice::FollowSelection,
    );
    (directory, store, activated, drafted)
}

#[test]
fn a_t1_activation_that_succeeds_leaves_the_database_beside_a_t1_key_file() {
    let (directory, store, activated, _drafted) = activate_on_t1(&PlatformFiles);

    let profile = activated.unwrap();

    assert_eq!(profile.key_protection().unwrap(), KeyProtection::OsKeychain);
    drop(profile);
    let left: Vec<String> = names(&directory)
        .into_iter()
        .filter(|name| is_of_the_creation(name))
        .collect();
    assert_eq!(left, ["profile.db", "profile.db.rootkey"]);
    assert_eq!(store.item_names().len(), 1, "the one item of the key file");
}

#[test]
fn a_t1_activation_whose_records_cannot_be_written_removes_the_staging_database() {
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);
    locked(&drafted.items).erase_root_key();

    let failed = activate_on(
        &store,
        &drafted,
        &database_path(&directory),
        &PlatformFiles,
        FirstRunChoice::FollowSelection,
    );

    assert!(
        matches!(failed, Err(ActivationError::Step(_))),
        "{:?}",
        failed.err()
    );
    assert_nothing_of_the_creation_is_left(&directory);
}

#[test]
fn a_t1_activation_that_loses_the_key_file_race_is_already_exists_and_removes_only_its_staging_database()
 {
    let failing = Failing {
        create_new: Some(io::ErrorKind::AlreadyExists),
        promote: Promotion::Real,
    };

    let (directory, _store, activated, _drafted) = activate_on_t1(&failing);

    assert!(
        matches!(activated, Err(ActivationError::AlreadyExists)),
        "{:?}",
        activated.err()
    );
    assert_nothing_of_the_creation_is_left(&directory);
}

#[test]
fn a_t1_key_file_that_cannot_be_written_removes_the_staging_database_and_a_retry_succeeds() {
    let failing = Failing {
        create_new: Some(io::ErrorKind::PermissionDenied),
        promote: Promotion::Real,
    };
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let first = drafted_on(&store);

    let failed = activate_on(
        &store,
        &first,
        &database,
        &failing,
        FirstRunChoice::FollowSelection,
    );

    assert!(
        matches!(failed, Err(ActivationError::Step(_))),
        "{:?}",
        failed.err()
    );
    assert_nothing_of_the_creation_is_left(&directory);
    let second = drafted_on(&store);
    let retried = activate_on(
        &store,
        &second,
        &database,
        &PlatformFiles,
        FirstRunChoice::FollowSelection,
    );
    assert!(retried.is_ok(), "{:?}", retried.err());
}

#[test]
fn a_t1_promotion_that_fails_before_the_rename_removes_the_key_file_and_the_staging_database() {
    let failing = Failing {
        create_new: None,
        promote: Promotion::FailsBefore(io::ErrorKind::PermissionDenied),
    };

    let (directory, _store, activated, _drafted) = activate_on_t1(&failing);

    assert!(
        matches!(activated, Err(ActivationError::Step(_))),
        "{:?}",
        activated.err()
    );
    assert_nothing_of_the_creation_is_left(&directory);
}

/// ADR 0025 R19 on T1: the profile of a listed device is renamed into place with its key file,
/// the activation is `WrittenUnsynced` and erases the draft, and the profile opens.
#[test]
fn a_t1_promotion_whose_sync_fails_after_the_rename_is_written_unsynced_and_keeps_the_profile() {
    let failing = Failing {
        create_new: None,
        promote: Promotion::FailsAfterTheRename,
    };
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);

    let activated = activate_on(
        &store,
        &drafted,
        &database_path(&directory),
        &failing,
        FirstRunChoice::FollowSelection,
    );

    assert!(
        matches!(
            activated,
            Err(ActivationError::WrittenUnsynced(StoreError::Io(
                io::ErrorKind::InvalidInput
            )))
        ),
        "{:?}",
        activated.err()
    );
    assert!(holds_nothing(&drafted));
    let left: Vec<String> = names(&directory)
        .into_iter()
        .filter(|name| is_of_the_creation(name))
        .collect();
    assert_eq!(left, ["profile.db", "profile.db.rootkey"]);
    let opened = open_with_the_password(&store, &database_path(&directory));
    assert_eq!(opened.device_id(), device(DEVICE));
    assert_eq!(opened.key_protection().unwrap(), KeyProtection::OsKeychain);
}

/// Opens the profile at `database` with the password of the drafter.
fn open_with_the_password(store: &CountingKeyStore, database: &Path) -> Profile {
    with_key_store(store, || {
        Profile::open_existing_in(database, PASSWORD.as_bytes(), &DraftEnvironment::for_open())
    })
    .unwrap()
}

#[test]
fn the_selection_without_a_store_is_t2_and_the_staged_creation_is_the_same() {
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    let drafted = drafted_on(&store);

    let activated = activate_on(
        &store,
        &drafted,
        &database_path(&directory),
        &PlatformFiles,
        FirstRunChoice::FollowSelection,
    );

    assert_eq!(
        activated.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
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
    const fn after(when: Busy) -> Self {
        Self {
            when,
            busy: AtomicBool::new(false),
        }
    }
}

impl FileSystem for StagingGoesBusy {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        if matches!(self.when, Busy::AfterTheFailedPromotion) {
            self.busy.store(true, Ordering::SeqCst);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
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
            Err(ActivationError::Leftover(StoreError::Io(
                io::ErrorKind::ResourceBusy
            )))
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
            Err(ActivationError::Leftover(StoreError::Io(
                io::ErrorKind::PermissionDenied
            )))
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
