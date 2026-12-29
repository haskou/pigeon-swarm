// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a whole profile takes the temporary files of its key file and
//! its locators, under the lock of that profile only (cases 15 to 21).
//!
//! The files are raw planted bytes: these tests are about names and order, and
//! nothing here opens a file. The one exception is the locator of kind `0x10`,
//! planted canonical: its name is listed before its file goes and its item is
//! removed with the profile, through a store double that answers
//! `Deleted`; it stands in for the credential store, not for cryptography.

use std::fs;
use std::io;
use std::path::Path;

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, PlatformFiles, ProfileRemoved};

const DATABASE: &str = "profile.db";
const LOCK_SIDECAR: &str = "profile.db.lock";
const KEY_FILE: &str = "profile.db.rootkey";
/// The locator of every kind that has one (ADR 0008 section 2.8).
const LOCATORS: [&str; 5] = [
    "profile.db.locator-02",
    "profile.db.locator-03",
    "profile.db.locator-04",
    "profile.db.locator-05",
    "profile.db.locator-10",
];

/// The mark of a question to the security chip.
const CHIP_MARK: &str = "profile.db.chip-asked";

/// The key file, every locator, the mark of a question to the chip, and the fixed
/// and a numbered temporary of each.
fn key_files_with_temporaries() -> Vec<String> {
    [KEY_FILE, CHIP_MARK]
        .into_iter()
        .chain(LOCATORS)
        .flat_map(|file| {
            [
                file.to_owned(),
                format!("{file}.tmp"),
                format!("{file}.tmp-3"),
            ]
        })
        .collect()
}

/// [`key_files_with_temporaries`], the database and its `SQLite` sidecars.
fn every_file_of_a_profile() -> Vec<String> {
    let mut names = key_files_with_temporaries();
    names.extend(database_files());
    names
}

fn database_files() -> [String; 4] {
    ["", "-wal", "-shm", "-journal"].map(|tail| format!("{DATABASE}{tail}"))
}

/// The locator of kind `0x10`, which is planted canonical.
const T1_LOCATOR: &str = "profile.db.locator-10";

fn plant(directory: &Path, names: &[String]) -> io::Result<()> {
    names.iter().try_for_each(|name| {
        if name == T1_LOCATOR {
            pigeon_test_support::files::write(
                directory.join(name),
                [&[1, 0x10][..], &[7; 24]].concat(),
            )
        } else {
            pigeon_test_support::files::write(directory.join(name), b"sealed wrap")
        }
    })
}

/// A store that is there and answers `Deleted` to every removal.
struct DeletingStore;

impl OpenedForTests for DeletingStore {}

impl FactorSource for DeletingStore {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a removal never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a removal never creates an item");
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a removal never reads a value");
    }
}

fn listing(directory: &Path) -> io::Result<Vec<String>> {
    let mut names = fs::read_dir(directory)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<String>>>()?;
    names.sort();
    Ok(names)
}

#[test]
fn removing_a_profile_with_temporaries_leaves_only_the_lock_sidecar() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    plant(directory.path(), &every_file_of_a_profile()).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        files.remove_profile(&mut lock, &DeletingStore),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(listing(directory.path()).unwrap(), [LOCK_SIDECAR]);
}

#[test]
fn a_key_file_temporary_that_cannot_go_keeps_the_key_file_and_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    plant(directory.path(), &every_file_of_a_profile()).unwrap();
    let in_the_way = directory.path().join("profile.db.rootkey.tmp-3");
    pigeon_test_support::files::remove_file(&in_the_way).unwrap();
    pigeon_test_support::files::create_dir(&in_the_way).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();

    let removal = files.remove_profile(&mut lock, &DeletingStore);

    assert!(matches!(removal, Err(StoreError::Io(_))));
    assert!(directory.path().join(KEY_FILE).exists());
    for locator in LOCATORS {
        assert!(directory.path().join(locator).exists(), "{locator}");
    }
    pigeon_test_support::files::remove_dir(&in_the_way).unwrap();
    assert_eq!(
        files.remove_profile(&mut lock, &DeletingStore),
        Ok(ProfileRemoved::Complete)
    );
    assert_eq!(listing(directory.path()).unwrap(), [LOCK_SIDECAR]);
}

/// Once the key file is gone the removal answers what it kept, no error: the T1 locator whose
/// temporary is in the way stays, its name was listed and its item removed, so no list is left
/// either.
#[test]
fn a_locator_temporary_that_cannot_go_keeps_that_locator_and_not_the_others() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    plant(directory.path(), &every_file_of_a_profile()).unwrap();
    let kept = T1_LOCATOR;
    let in_the_way = directory.path().join("profile.db.locator-10.tmp-3");
    pigeon_test_support::files::remove_file(&in_the_way).unwrap();
    pigeon_test_support::files::create_dir(&in_the_way).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let removal = files.remove_profile(&mut lock, &DeletingStore);

    assert_eq!(removal, Ok(ProfileRemoved::LocatorKept));
    assert_eq!(
        listing(directory.path()).unwrap(),
        [kept, "profile.db.locator-10.tmp-3", LOCK_SIDECAR]
    );
}

#[test]
fn clearing_an_incomplete_creation_removes_every_temporary() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    let mut names = key_files_with_temporaries();
    names.extend([
        "profile.db.creating".to_owned(),
        "profile.db.creating-journal".to_owned(),
    ]);
    plant(directory.path(), &names).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    files.clear_incomplete_creation(&mut lock).unwrap();

    // The name of the T1 locator stays listed for the next clean-up.
    assert_eq!(
        listing(directory.path()).unwrap(),
        [LOCK_SIDECAR, ATTEMPT_LIST]
    );
}

#[test]
fn clearing_beside_a_database_file_removes_no_temporary() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    plant(directory.path(), &every_file_of_a_profile()).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let before = listing(directory.path()).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let cleared = files.clear_incomplete_creation(&mut lock);

    assert_eq!(cleared, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(listing(directory.path()).unwrap(), before);
}

#[test]
fn the_lock_of_another_database_removes_no_temporary() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    plant(directory.path(), &key_files_with_temporaries()).unwrap();
    let mut lock_of_another = ProfileLock::acquire(&directory.path().join("other.db")).unwrap();
    let before = listing(directory.path()).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let removal = files.remove_profile(&mut lock_of_another, &DeletingStore);
    let clearing = files.clear_incomplete_creation(&mut lock_of_another);

    assert_eq!(
        removal,
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(
        clearing,
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(listing(directory.path()).unwrap(), before);
}

#[test]
fn a_removal_leaves_the_temporaries_of_a_profile_locked_elsewhere() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    let neighbour = directory.path().join("profilex.db");
    let held_elsewhere = ProfileLock::acquire(&neighbour).unwrap();
    let temporary_of_the_neighbour = directory.path().join("profilex.db.rootkey.tmp-3");
    pigeon_test_support::files::write(&temporary_of_the_neighbour, b"sealed wrap").unwrap();
    plant(directory.path(), &every_file_of_a_profile()).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        files.remove_profile(&mut lock, &DeletingStore),
        Ok(ProfileRemoved::Complete)
    );

    assert!(temporary_of_the_neighbour.exists());
    drop(held_elsewhere);
}

/// The attempt list and its two temporaries (ADR 0008 section 2.10).
const ATTEMPT_LIST: &str = "profile.db.t1-attempts";

fn attempt_list_temporaries() -> [String; 2] {
    [
        format!("{ATTEMPT_LIST}.tmp"),
        format!("{ATTEMPT_LIST}.tmp-3"),
    ]
}

/// With no attempt list, the removal also sweeps the temporaries a crashed list
/// write left.
#[test]
fn removing_a_profile_sweeps_the_temporaries_of_an_absent_attempt_list() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    let mut names = every_file_of_a_profile();
    names.extend(attempt_list_temporaries());
    plant(directory.path(), &names).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        files.remove_profile(&mut lock, &DeletingStore),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(listing(directory.path()).unwrap(), [LOCK_SIDECAR]);
}

/// Clearing an incomplete creation keeps the attempt list and its temporaries
/// as they are: with no
/// locator of kind `0x10` it does not read, write or sweep the list (its one
/// write lists such a locator). The key file is beside the staging
/// database of its creation, which the clearing removes too (spec section
/// 3.15.7, "Lifetime").
#[test]
fn clearing_an_incomplete_creation_keeps_the_attempt_list_and_its_temporaries() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join(DATABASE);
    let without_a_t1_locator: Vec<String> = key_files_with_temporaries()
        .into_iter()
        .filter(|name| !name.starts_with(T1_LOCATOR))
        .chain([format!("{DATABASE}.creating")])
        .collect();
    plant(directory.path(), &without_a_t1_locator).unwrap();
    let list_names: Vec<String> = std::iter::once(ATTEMPT_LIST.to_owned())
        .chain(attempt_list_temporaries())
        .collect();
    plant(directory.path(), &list_names).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    files.clear_incomplete_creation(&mut lock).unwrap();

    let mut expected = list_names;
    expected.push(LOCK_SIDECAR.to_owned());
    expected.sort();
    assert_eq!(listing(directory.path()).unwrap(), expected);
}
