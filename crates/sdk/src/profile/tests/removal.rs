// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a profile's files under the lock it holds (card PS-865,
//! holder decision SL-HOLD865, findings E5 and E6): the discard of a recovery
//! and the deletion by the device close the database and keep the profile lock
//! until the last file went; every locator goes; the lock sidecar stays. Card
//! PS-963 (holder SL-HOLD-PS963-r2 5/7, S8 and S9): the T1 item goes too, through
//! the `os-keychain` source the removal is given, and a discard that kept it
//! warns by its class only.
//!
//! Real profiles, real Argon2id and real files in a temporary directory; the
//! credential store is a scripted source, never the real bus.

use crate::test_files;
use std::cell::RefCell;

use pigeon_platform::{
    capability::Presence,
    keystore::{
        Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput,
        KeyLocator, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
        test_opening::OpenedForTests,
    },
    profile_lock::{LockError, ProfileLock},
};
use pigeon_store::key_files::ProfileRemoved;

use super::*;
use crate::recovery::discard::discard_through;

/// The name of the T1 item of these tests: printable text, so a warning that
/// showed it would be caught as text.
const T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// A new profile at `<directory>/profile.db`, with the stray locator of a T0
/// kind and a canonical locator of the T1 kind naming [`T1_NAME`] beside it, as
/// a crashed kind change could leave them (holder 3/7 H6r: before card PS-959 a
/// profile opens only as T2, so the T1 locator is planted after the open).
fn profile_with_stray_locators(directory: &tempfile::TempDir) -> (PathBuf, Profile) {
    let path = database_path(directory);
    let profile = {
        let _slot = exclusive_memory_lock();
        Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap()
    };
    test_files::write(sibling(&path, ".locator-01"), b"left by a crash").unwrap();
    test_files::write(
        sibling(&path, ".locator-10"),
        [&[1, 0x10][..], T1_NAME].concat(),
    )
    .unwrap();
    (path, profile)
}

/// A scripted `os-keychain` source: it answers `availability` and `removal`, and
/// counts every call.
struct ScriptedSource {
    availability: Availability,
    removal: Result<Removal, FactorSourceError>,
    calls: AtomicUsize,
}

impl ScriptedSource {
    const fn answering(
        availability: Availability,
        removal: Result<Removal, FactorSourceError>,
    ) -> Self {
        Self {
            availability,
            removal,
            calls: AtomicUsize::new(0),
        }
    }

    /// A store where the item is there and goes on removal.
    const fn deleting() -> Self {
        Self::answering(Availability::Present, Ok(Removal::Deleted))
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn call(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl OpenedForTests for ScriptedSource {}

impl FactorSource for ScriptedSource {
    fn kind(&self) -> FactorKind {
        self.call();
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.call();
        self.availability
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.call();
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a removal never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a removal never creates an item");
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.call();
        self.removal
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

/// `<db><suffix>`, named here because the store hands out the path of no key
/// file (card PS-865, finding E3).
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The real file system that, at every removal, tries to take the lock of
/// `database` the way a second process would and records whether the lock was
/// held, and fails the removal of the file whose role is `fails`.
struct SecondOpener {
    database: PathBuf,
    fails: Option<TargetRole>,
    refused: RefCell<Vec<bool>>,
}

impl SecondOpener {
    fn on(database: &Path) -> Self {
        Self {
            database: database.to_path_buf(),
            fails: None,
            refused: RefCell::new(Vec::new()),
        }
    }
}

impl FileSystem for SecondOpener {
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
        let second = ProfileLock::acquire(&self.database);
        self.refused
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
        drop(second);
        if self.fails == Some(target.role()) {
            return Err(io::Error::other("refused by the test"));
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

/// Finding E5: from the first removal to the last, no second lock of the
/// database can be taken, so no other process opens or creates the profile in
/// between; afterwards the lock is free again.
#[test]
fn the_removal_holds_the_profile_lock_until_the_last_file_went() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = SecondOpener::on(&path);

    let removed = profile.remove_files(&opener, &ScriptedSource::deleting());

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    let attempts = opener.refused.into_inner();
    assert_eq!(
        attempts.len(),
        10,
        "four database files, the key file, five locators"
    );
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    drop(ProfileLock::acquire(&path).unwrap());
}

/// Findings E5 and E6 for the discard of a recovery: the same lock held, and
/// every file but the lock sidecar gone, the locators of every kind included.
#[test]
fn a_discarded_profile_is_removed_under_its_own_lock_and_leaves_only_the_lock_sidecar() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = SecondOpener::on(&path);
    let source = ScriptedSource::deleting();

    discard_through(profile, &opener, &source);

    assert!(
        source.calls() > 0,
        "the T1 item is removed through the source"
    );
    let attempts = opener.refused.into_inner();
    assert_eq!(attempts.len(), 10);
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
    assert!(sibling(&path, ".lock").exists(), "the lock sidecar stays");
}

/// Review SL-PS804 L3 at the level of the profile: a database file that cannot
/// be removed keeps the key file and the locators, so the profile still opens.
#[test]
fn a_database_file_that_cannot_be_removed_keeps_the_key_file_and_the_locators() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let opener = SecondOpener {
        fails: Some(TargetRole::Database),
        ..SecondOpener::on(&path)
    };

    let result = profile.remove_files(&opener, &ScriptedSource::deleting());

    assert!(matches!(
        result,
        Err(ProfileError::Store(StoreError::Io(io::ErrorKind::Other)))
    ));
    assert!(sibling(&path, ".rootkey").exists());
    assert!(sibling(&path, ".locator-01").exists());
    assert!(sibling(&path, ".locator-10").exists());
}

/// A handle that holds no lock (the play of a second process, card PS-730)
/// removes nothing, even once the handle that held the lock is gone: it does
/// not take the lock anew, which would open the gap of finding E5.
#[test]
fn a_handle_without_the_lock_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = profile_with_stray_locators(&directory);
    let second = {
        let _slot = exclusive_memory_lock();
        Profile::sharing_the_file(|| Profile::open(&path, PASSWORD.as_bytes())).unwrap()
    };
    drop(first);
    let before = file_names(directory.path());

    let source = ScriptedSource::deleting();

    let result = second.remove_files(&PlatformFiles, &source);

    assert!(matches!(result, Err(ProfileError::AlreadyOpen)));
    assert_eq!(file_names(directory.path()), before);
}

/// S9 (escape E8): a handle that holds no lock asks the T1 source nothing, not
/// even its kind, and the canonical T1 locator stays.
#[test]
fn a_handle_without_a_lock_asks_the_source_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, first) = profile_with_stray_locators(&directory);
    let second = {
        let _slot = exclusive_memory_lock();
        Profile::sharing_the_file(|| Profile::open(&path, PASSWORD.as_bytes())).unwrap()
    };
    drop(first);
    let source = ScriptedSource::deleting();

    let result = second.remove_files(&PlatformFiles, &source);

    assert!(matches!(result, Err(ProfileError::AlreadyOpen)));
    assert_eq!(source.calls(), 0);
    assert_eq!(
        std::fs::read(sibling(&path, ".locator-10")).unwrap(),
        [&[1, 0x10][..], T1_NAME].concat()
    );
}

/// S8, mutant q32: a discard whose T1 item stays (the store could not remove
/// it) warns once, by the constant class only: no name, no path, no password.
#[test]
fn a_discard_whose_item_stays_warns_the_class_only() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = profile_with_stray_locators(&directory);
    let source = ScriptedSource::answering(
        Availability::Absent,
        Err(FactorSourceError::Temporary(TemporaryReason::StoreLocked)),
    );

    let warnings = Warnings::default();
    tracing::subscriber::with_default(warnings.clone(), || {
        discard_through(profile, &PlatformFiles, &source);
    });

    assert!(!path.exists(), "the database is gone");
    assert!(
        sibling(&path, ".t1-attempts").exists(),
        "the name stays listed"
    );
    let warnings = warnings.0.lock().unwrap();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(
        warnings[0].contains("key store item is kept"),
        "{warnings:?}"
    );
    assert!(!warnings[0].contains('/'), "no path: {warnings:?}");
    assert!(!warnings[0].contains(PASSWORD), "{warnings:?}");
    let name = std::str::from_utf8(T1_NAME).unwrap();
    assert!(!warnings[0].contains(name), "{warnings:?}");
}
