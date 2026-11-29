// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of a draft after an activation that did not finish (ADR 0025 R19; spec section
//! 3.15.7, *Lifetime* and *Clearing order*): every exit that erases the draft clears, under the
//! profile lock and after the memory wipe, the key file and the staging database that the
//! activation could not remove at its path; a database file, and a key file whose database moved
//! away, are kept byte for byte.
//!
//! Real files in temporary directories, the real profile lock, the real Argon2id at the test cost
//! and real `SQLCipher` databases; the T1 store is the counting store of `test_environment`. The
//! leftover is planted by a real activation whose file system fails the promotion and then the
//! removal of the key file ([`KeyFileStays`]).

use std::{
    fs, io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_platform::{
    key_files::{
        KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile,
        StagingPromotion, TargetRole,
    },
    keystore::{KeyLocator, PreparedLocator},
    profile_lock::ProfileLock,
};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};

use super::{
    Drafted, PASSWORD,
    activation::{
        activate, activate_through, database_path, holds_nothing, key_file_path, names, real_stat,
        sibling,
    },
    drafted,
    key_protection::{activate_on, drafted_on},
    seed,
};
use crate::{
    linking::{DeviceDrafter, ProvisionedSeed},
    new_device_draft::{
        ActivationError, LeftoverClass, LeftoverFiles, LeftoverReport, activate::Ports,
    },
    profile::{
        FirstRunChoice, Profile,
        environment::DraftEnvironment,
        test_environment::{CountingKeyStore, Script, StoreCall},
        tests::log_capture::Capture,
    },
    test_files,
};

/// The name and bytes of every file in `directory` but the lock sidecar.
fn files_of(directory: &tempfile::TempDir) -> Vec<(String, Vec<u8>)> {
    names(directory)
        .into_iter()
        .map(|name| {
            let bytes = fs::read(directory.path().join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

/// The real file system, except that the promotion fails before it renames and from then on
/// the key file cannot be removed: the undoing of the activation stops at the key file, so the
/// key file and the staging database both stay (`Leftover`).
struct KeyFileStays {
    promoted: AtomicBool,
}

impl KeyFileStays {
    const fn new() -> Self {
        Self {
            promoted: AtomicBool::new(false),
        }
    }
}

impl FileSystem for KeyFileStays {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile)
            && self.promoted.load(Ordering::SeqCst)
        {
            return Err(io::Error::other("the key file cannot be removed"));
        }
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, _promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.promoted.store(true, Ordering::SeqCst);
        Err(io::Error::other("disk full"))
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

/// The precondition of every test here: the activation returned `Leftover` and left its key
/// file beside its staging database.
fn assert_a_leftover(failed: Result<Profile, ActivationError>, database: &Path) {
    assert!(
        matches!(failed, Err(ActivationError::Leftover(_))),
        "{:?}",
        failed.err()
    );
    assert!(key_file_path(database).is_file(), "the key file stayed");
    assert!(
        sibling(database, ".creating").is_file(),
        "the staging database stayed"
    );
}

/// The classes of `report`, in order.
fn classes_of(report: &LeftoverReport) -> Vec<LeftoverClass> {
    report.iter().map(LeftoverFiles::class).collect()
}

/// A non-empty directory at the name of the staging journal of `database`: a clearing removes
/// the key file and the staging database, then cannot remove the journal.
fn plant_a_journal_that_cannot_be_removed(database: &Path) {
    let journal = sibling(database, ".creating-journal");
    if journal.exists() {
        test_files::remove_file(&journal).unwrap();
    }
    test_files::create_dir(&journal).unwrap();
    test_files::write(journal.join("inside"), b"x").unwrap();
}

/// A real T2 activation of `drafted` at `database` that ends in `Leftover`.
fn leave_a_leftover(drafted: &Drafted, database: &Path) {
    let failed = activate_through(
        drafted,
        database,
        &Ports {
            files: &KeyFileStays::new(),
            stat: &real_stat,
        },
    );
    assert_a_leftover(failed, database);
}

// ---- each exit of the wipe clears the recorded path ------------------------------------------

#[test]
fn erasing_the_draft_after_a_leftover_removes_its_files() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let mut drafted = drafted();
    leave_a_leftover(&drafted, &database);

    drafted.draft.erase();

    assert!(holds_nothing(&drafted));
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn dropping_the_draft_after_a_leftover_removes_its_files() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    drop(draft);

    assert!(!drafter.holds_password());
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_new_draft_after_a_leftover_removes_the_files_of_the_first() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);

    let second = drafted
        .drafter
        .draft(&ProvisionedSeed::new(&seed()))
        .unwrap();

    assert!(holds_nothing(&drafted), "the first draft is erased");
    assert_eq!(names(&directory), Vec::<String>::new());
    drop(second);
}

/// The backstop exit: the draft went while another handle held the lock of the path, so its
/// clearing kept the path recorded; the drop of the drafter, the last holder of the record,
/// clears it once the lock is free.
#[test]
fn dropping_the_drafter_and_its_draft_after_a_leftover_removes_its_files() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;
    let before = files_of(&directory);

    let held = ProfileLock::acquire(&database).unwrap();
    drop(draft);
    assert_eq!(files_of(&directory), before, "a held lock is never cleared");
    drop(held);
    drop(drafter);

    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn wipe_after_a_leftover_removes_its_files_and_reports_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    let report = drafter.wipe(draft);

    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(report.is_empty(), "{report:?}");
}

#[test]
fn a_t1_leftover_is_cleared_and_its_attempt_list_cleaned_up() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);
    let failed = activate_on(
        &store,
        &drafted,
        &database,
        &KeyFileStays::new(),
        FirstRunChoice::FollowSelection,
    );
    assert_a_leftover(failed, &database);
    let [item] = <[Vec<u8>; 1]>::try_from(store.item_names()).unwrap();
    let removed =
        |store: &CountingKeyStore| store.count(|call| *call == StoreCall::Remove(item.clone()));
    let before = removed(&store);

    drop(drafted);

    assert_eq!(removed(&store) - before, 1, "P3 once, after the clearing");
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    let left: Vec<String> = names(&directory)
        .into_iter()
        .filter(|name| name != "profile.db.t1-attempts")
        .collect();
    assert_eq!(
        left,
        Vec::<String>::new(),
        "no key file, staging file or locator"
    );
}

// ---- a clearing that fails -------------------------------------------------------------------

/// A non-empty directory at the name of the staging journal: the clearing removes the key file
/// and the staging database, then cannot remove the journal. The memory wipe does not wait on
/// that outcome.
#[test]
fn a_wipe_whose_removal_fails_still_erases_the_draft() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let mut drafted = drafted();
    leave_a_leftover(&drafted, &database);
    plant_a_journal_that_cannot_be_removed(&database);

    drafted.draft.erase();

    assert!(holds_nothing(&drafted));
    assert!(!drafted.drafter.holds_password());
    assert!(drafted.drafter.live_items().is_none());
    assert!(
        !key_file_path(&database).exists(),
        "the clearing ran up to the file it could not remove"
    );
    assert_eq!(names(&directory), ["profile.db.creating-journal"]);
}

/// The typed result names the class, and neither its `Debug` text nor any line the wipe logs,
/// at any level, holds the directory or the name of the profile.
#[test]
fn a_wipe_whose_removal_fails_reports_not_removed_with_no_path_in_its_text() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    plant_a_journal_that_cannot_be_removed(&database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;
    let capture = Capture::install();

    let report = drafter.wipe(draft);

    assert_eq!(classes_of(&report), [LeftoverClass::NotRemoved]);
    let printed = format!("{report:?}");
    let logged = capture.text();
    let directory_text = directory.path().to_string_lossy().into_owned();
    for text in [&printed, &logged] {
        assert!(!text.contains(&directory_text), "{text}");
        assert!(!text.contains("profile.db"), "{text}");
    }
}

/// Another handle holds the lock of the path: the wipe cannot prove anything there, so it
/// removes nothing and says the path was not checked.
#[test]
fn a_wipe_at_a_path_another_handle_locks_reports_not_checked_and_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;
    let before = files_of(&directory);
    let held = ProfileLock::acquire(&database).unwrap();

    let report = drafter.wipe(draft);

    assert_eq!(files_of(&directory), before);
    assert_eq!(classes_of(&report), [LeftoverClass::NotChecked]);
    drop(held);
}

/// A key-file name that cannot be read (a directory at it) under a lock the wipe takes: the
/// proof fails before any removal, so the class comes from the unread name, not from the lock.
#[test]
fn an_unreadable_name_reports_not_checked_and_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    let key_file = key_file_path(&database);
    test_files::remove_file(&key_file).unwrap();
    test_files::create_dir(&key_file).unwrap();
    test_files::write(key_file.join("inside"), b"x").unwrap();
    let staging = sibling(&database, ".creating");
    let (names_before, staging_before) = (names(&directory), fs::read(&staging).unwrap());
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    let report = drafter.wipe(draft);

    assert_eq!(classes_of(&report), [LeftoverClass::NotChecked]);
    assert_eq!(names(&directory), names_before);
    assert_eq!(fs::read(&staging).unwrap(), staging_before);
    assert!(key_file.join("inside").is_file());
    assert!(
        ProfileLock::acquire(&database).is_ok(),
        "the lock of the path was free: the wipe took it"
    );
}

// ---- Clearing order holds at a recorded path (negative controls) -----------------------------

#[test]
fn a_wipe_beside_a_key_file_whose_database_moved_away_keeps_every_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    test_files::remove_file(sibling(&database, ".creating")).unwrap();
    let journal = sibling(&database, ".creating-journal");
    if journal.exists() {
        test_files::remove_file(&journal).unwrap();
    }
    let before = files_of(&directory);
    assert_eq!(names(&directory), ["profile.db.rootkey"]);

    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    let report = drafter.wipe(draft);

    assert_eq!(files_of(&directory), before);
    assert!(report.is_empty(), "{report:?}");
}

#[test]
fn a_wipe_at_a_path_that_holds_a_database_keeps_every_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    test_files::rename(sibling(&database, ".creating"), &database).unwrap();
    let before = files_of(&directory);

    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    let report = drafter.wipe(draft);

    assert_eq!(files_of(&directory), before);
    assert!(report.is_empty(), "{report:?}");
}

// ---- what a retry forgets --------------------------------------------------------------------

/// A retry that passes step 1 at the recorded path forgets it. The activated profile stays
/// open over the wipe: a path still recorded would meet its held lock and be reported.
#[test]
fn a_retry_that_activates_at_the_path_leaves_nothing_for_the_wipe() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    let activated = activate(&drafted, &database).unwrap();
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    let report = drafter.wipe(draft);

    assert!(report.is_empty(), "{report:?}");
    drop(activated);
    assert_eq!(names(&directory), ["profile.db", "profile.db.rootkey"]);
    let reopened = Profile::open_existing_in(
        &database,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open(),
    );
    assert!(reopened.is_ok(), "{:?}", reopened.err());
}

#[test]
fn a_retry_at_another_path_keeps_the_first_path_recorded() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (at_first, at_second) = (database_path(&first), database_path(&second));
    let drafted = drafted();
    leave_a_leftover(&drafted, &at_first);
    let activated = activate(&drafted, &at_second).unwrap();
    drop(activated);

    drop(drafted);

    assert_eq!(names(&first), Vec::<String>::new());
    assert_eq!(names(&second), ["profile.db", "profile.db.rootkey"]);
    let reopened = Profile::open_existing_in(
        &at_second,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open(),
    );
    assert!(reopened.is_ok(), "{:?}", reopened.err());
}

// ---- what the report and the log say ---------------------------------------------------------

/// The report names the database path the activation took and the directory that holds it, and
/// both `Debug` texts carry the class only.
#[test]
fn a_report_names_the_database_and_its_directory_and_prints_only_the_class() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    plant_a_journal_that_cannot_be_removed(&database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;

    let report = drafter.wipe(draft);

    assert!(!report.is_empty(), "{report:?}");
    let [left] = <[&LeftoverFiles; 1]>::try_from(report.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(left.database_path(), database);
    assert_eq!(left.profile_directory(), directory.path());
    assert_eq!(
        format!("{left:?}"),
        "LeftoverFiles { class: NotRemoved, .. }"
    );
    assert_eq!(
        format!("{report:?}"),
        "[LeftoverFiles { class: NotRemoved, .. }]"
    );
}

/// An exit that cannot return the report logs the class of what it could not clear.
#[test]
fn a_drop_that_cannot_clear_logs_the_class() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    leave_a_leftover(&drafted, &database);
    plant_a_journal_that_cannot_be_removed(&database);
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;
    let capture = Capture::install();

    drop(draft);

    let logged = capture.text();
    assert!(logged.contains("class=NotRemoved"), "{logged}");
    drop(drafter);
}
