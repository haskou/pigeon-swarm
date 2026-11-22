// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of a profile, end to end through the product entries
//! (card PS-959, holder notes SL-HOLD-PS959, -r2 and -r3 5/8): the tier of a
//! first run, the T1 set-up order and its crash points c1 to c5, the dispatch of
//! an unlock by kind, and the clean-up of the attempt list at an open and at a
//! creation.
//!
//! Real files under a real profile lock, the real Argon2id and HKDF; the T1
//! store is the counting store of `test_environment`, installed on the thread
//! of the test, so the environments the product code makes itself see it. A
//! file-system double is used only to fail one write.

use crate::profile::environment::kdf_cost_of_this_build;
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_platform::{
    key_files::{
        AttemptList, KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile,
        StagingPromotion, TargetRole,
    },
    keystore::{
        Availability, FactorSourceError, KeyLocator, KeyLossReason, PreparedLocator, Removal,
        TemporaryReason,
    },
};
use pigeon_store::key_files::SupersededName;

use super::super::{
    key_protection::{KeyProtection, KeyStoreClass, SetUpRefusal, clean_up_under_lock},
    test_environment::{
        CountingKeyStore, Crash, NAME_LEN, NAME_PREFIX, Script, StoreCall, with_key_store,
    },
};
use super::*;

mod raise;

/// The kind byte of tier T1, `os-keychain` (ADR 0008 section 2.8).
const T1_KIND: u8 = 0x10;
/// The kind byte of tier T2, `none`.
const T2_KIND: u8 = 0x20;

const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

// ---- helpers ---------------------------------------------------------------------

fn is_available(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Available)
}

fn is_prepare(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Prepare)
}

fn is_create(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Create(_))
}

fn is_remove(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Remove(_))
}

/// The suffix of the key file beside the database (ADR 0008 section 2.10).
const KEY_FILE: &str = ".rootkey";
/// The suffix of the T1 locator, `<db>.locator-10`.
const T1_LOCATOR: &str = ".locator-10";
/// The suffix of the T1 attempt list (PS-967).
const ATTEMPT_LIST: &str = ".t1-attempts";

/// The file beside the database at `path` that `suffix` names.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

/// The kind byte of the key file at `path`.
fn kind_on_disk(path: &Path) -> u8 {
    KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())
        .unwrap()
        .read_for_unlock()
        .unwrap()
        .0
        .factor_kind()
}

/// The payload of the T1 locator of the key file at `path`.
fn t1_name_on_disk(path: &Path) -> Vec<u8> {
    let (_, locator) = KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())
        .unwrap()
        .read_for_unlock()
        .unwrap();
    locator.unwrap().payload().to_vec()
}

/// The names the attempt list at `path` holds, or `None` without a list.
fn listed(path: &Path) -> Option<Vec<Vec<u8>>> {
    let bytes = match std::fs::read(sibling(path, ATTEMPT_LIST)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => panic!("the attempt list cannot be read: {error}"),
    };
    Some(
        AttemptList::decode(&bytes)
            .unwrap()
            .entries()
            .iter()
            .map(|entry| entry.name().bytes().to_vec())
            .collect(),
    )
}

/// The bytes of every file of the profile at `path` but its lock file.
fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    file_names(directory)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

fn create_on(store: &CountingKeyStore, path: &Path) -> Result<Profile, ProfileError> {
    with_key_store(store, || {
        Profile::open_or_create(path, PASSWORD.as_bytes(), SEED)
    })
}

fn create_with_choice_on(
    store: &CountingKeyStore,
    path: &Path,
    choice: FirstRunChoice,
) -> Result<Profile, ProfileError> {
    with_key_store(store, || {
        Profile::open_or_create_with_choice(path, PASSWORD.as_bytes(), SEED, choice)
    })
}

fn open_on(store: &CountingKeyStore, path: &Path) -> Result<Profile, ProfileError> {
    with_key_store(store, || Profile::open(path, PASSWORD.as_bytes()))
}

/// Opens a new profile over `files`, under `store`.
fn create_over(
    store: &CountingKeyStore,
    path: &Path,
    files: &dyn FileSystem,
) -> Result<Profile, ProfileError> {
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    with_key_store(store, || {
        Profile::open_in(
            path,
            PASSWORD.as_bytes(),
            &seed,
            files,
            &Environment::for_open(),
        )
    })
}

/// Runs one clean-up of the attempt list at `path` with `store`, as the open,
/// the creation and the activation run it.
fn clean_up_at(store: &CountingKeyStore, path: &Path) {
    with_key_store(store, || {
        let files =
            KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build()).unwrap();
        let mut lock = ProfileLock::acquire(path).unwrap();
        clean_up_under_lock(&files, &mut lock, &Environment::for_open());
    });
}

/// A T1 creation that a scripted crash stops: the panic is caught here, so no
/// step after it runs, and the profile lock is released by the unwinding.
fn crash_a_creation(store: &CountingKeyStore, path: &Path) {
    let crashed = catch_unwind(AssertUnwindSafe(|| create_on(store, path)));
    assert!(crashed.is_err(), "the scripted crash did not happen");
}

/// The name of the one item `store` was asked to create.
fn created_name(store: &CountingKeyStore) -> Vec<u8> {
    let names: Vec<Vec<u8>> = store
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            StoreCall::Create(name) => Some(name),
            _ => None,
        })
        .collect();
    assert_eq!(names.len(), 1, "one create was asked");
    names[0].clone()
}

/// Leaves `count` entries at `path` that the store keeps answering
/// `AbsentPending` for: T1 creations whose `create` failed.
fn leave_pending_entries(path: &Path, count: usize) -> CountingKeyStore {
    let mut script = Script::present();
    script.create = Some(LOCKED);
    script.removals = vec![Ok(Removal::AbsentPending); 64];
    let store = CountingKeyStore::new(script);
    for _ in 0..count {
        assert!(create_on(&store, path).is_err());
    }
    assert_eq!(listed(path).map(|names| names.len()), Some(count));
    store
}

/// A healthy store that answers `AbsentPending` to every removal.
fn answering_pending() -> Script {
    let mut script = Script::present();
    script.removals = vec![Ok(Removal::AbsentPending); 64];
    script
}

/// The one write a [`OneWriteFails`] fails.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The write of the T1 locator fails before it writes.
    Locator,
    /// The exclusive write of the key file fails before it writes.
    KeyFile,
    /// Only the first exclusive write of a key file fails before it writes, so
    /// a later key-file write at the same path would succeed (the T2 fallback
    /// that the choice must not take once the T1 write began).
    FirstKeyFile,
    /// The exclusive write of the key file writes, then reports a failure (a
    /// directory sync that failed after the link, holder R3).
    KeyFileAfterTheLink,
    /// The retire of attempt entries fails (crash point c4).
    Retire,
    /// The record of the attempt fails on the disk, before it writes the list
    /// (a store error that no set-up refusal names).
    RecordIo,
    /// After the first record, the attempt list reads as absent, so the record
    /// is no longer listed when the key file is written.
    ListLostAfterTheRecord,
    /// The removal of the staging database fails: a clearing that fails after
    /// its key file went.
    StagingRemoval,
}

/// The file system of the platform with one scripted failure.
struct OneWriteFails {
    failure: Failure,
    recorded: AtomicBool,
    key_file_refused: AtomicBool,
}

impl OneWriteFails {
    const fn new(failure: Failure) -> Self {
        Self {
            failure,
            recorded: AtomicBool::new(false),
            key_file_refused: AtomicBool::new(false),
        }
    }
}

fn is_sibling(target: &KeyFileTarget<'_>, file: SiblingFile) -> bool {
    target.role() == TargetRole::Sibling(file)
}

impl FileSystem for OneWriteFails {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let is_list = path.to_string_lossy().ends_with(ATTEMPT_LIST);
        if is_list
            && self.failure == Failure::ListLostAfterTheRecord
            && self.recorded.load(Ordering::SeqCst)
        {
            return Err(ReadError::NotFound);
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if self.failure == Failure::Locator && is_sibling(&target, SiblingFile::Locator(T1_KIND)) {
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        let key_file = is_sibling(&target, SiblingFile::KeyFile);
        if key_file && self.failure == Failure::KeyFile {
            return Err(io::Error::other("disk full"));
        }
        if key_file
            && self.failure == Failure::FirstKeyFile
            && !self.key_file_refused.swap(true, Ordering::SeqCst)
        {
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.create_new_atomically(target, bytes)?;
        if key_file && self.failure == Failure::KeyFileAfterTheLink {
            return Err(io::Error::other("the directory could not be synced"));
        }
        Ok(())
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if self.failure == Failure::StagingRemoval && is_sibling(&target, SiblingFile::Staging) {
            return Err(io::Error::other(
                "the staging database could not be removed",
            ));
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
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        if self.failure == Failure::RecordIo {
            return Err(RecordAttemptError::Io(io::ErrorKind::StorageFull));
        }
        let recorded = PlatformFiles.record_attempt(target, prepared);
        self.recorded.store(true, Ordering::SeqCst);
        recorded
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        if self.failure == Failure::Retire {
            return Err(io::Error::other("disk full"));
        }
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

// ---- tier of a first run (K1, K2, K3, K5, K7 to K10) ---------------------------

#[test]
fn a_new_profile_on_an_answering_store_is_t1() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let profile = create_on(&store, &path).unwrap();

    assert_eq!(profile.key_protection().unwrap(), KeyProtection::OsKeychain);
    assert_eq!(kind_on_disk(&path), T1_KIND);
    let name = created_name(&store);
    assert_eq!(name.len(), NAME_LEN);
    assert!(name.starts_with(NAME_PREFIX));
    assert_eq!(
        t1_name_on_disk(&path),
        name,
        "the locator is the prepared name"
    );
    assert_eq!(store.item_names(), vec![name]);
    assert_eq!(
        listed(&path),
        None,
        "the entry is retired once the key file is written"
    );
    assert_eq!(store.count(is_remove), 0);
    let calls = store.calls();
    let prepare = calls.iter().position(is_prepare).unwrap();
    let create = calls.iter().position(is_create).unwrap();
    assert!(
        prepare < create,
        "the name is prepared, recorded, then stored"
    );
}

#[test]
fn a_new_profile_without_a_store_is_t2_with_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    let profile = create_on(&store, &path).unwrap();

    assert_eq!(
        profile.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(kind_on_disk(&path), T2_KIND);
    assert!(!sibling(&path, T1_LOCATOR).exists());
    assert_eq!(store.calls(), vec![StoreCall::Available]);
}

#[test]
fn a_temporary_store_writes_nothing_and_asks_nothing_more() {
    for reason in [
        TemporaryReason::StoreLocked,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::Unclassified,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = CountingKeyStore::new(Script::answering(Availability::Temporary(reason)));

        let refused = create_on(&store, &path).err().unwrap();

        assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
        assert_eq!(store.calls(), vec![StoreCall::Available], "{reason:?}");
        assert_eq!(
            file_names(directory.path()),
            Vec::<String>::new(),
            "{reason:?}"
        );
    }
}

#[test]
fn a_refused_password_or_database_file_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let empty = with_key_store(&store, || Profile::open_or_create(&path, b"", SEED));
    let empty_check = with_key_store(&store, || Profile::check_new(&path, b""));
    test_files::write(&path, b"a database without its key file").unwrap();
    let database_file = create_on(&store, &path);

    assert!(matches!(empty, Err(ProfileError::Password(_))));
    assert!(empty_check.is_err());
    assert!(matches!(
        database_file,
        Err(ProfileError::Store(StoreError::DatabaseFile))
    ));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn check_new_refuses_on_a_temporary_store_before_a_seed_is_shown() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Temporary(
        TemporaryReason::StoreLocked,
    )));

    let refused = with_key_store(&store, || Profile::check_new(&path, PASSWORD.as_bytes()));
    let chosen = with_key_store(&store, || {
        Profile::check_new_with_choice(
            &path,
            PASSWORD.as_bytes(),
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        )
    });
    store.set_script(Script::answering(Availability::Absent));
    let absent = with_key_store(&store, || Profile::check_new(&path, PASSWORD.as_bytes()));

    assert_eq!(
        refused.err().unwrap().key_store_class(),
        Some(KeyStoreClass::Temporary)
    );
    assert!(chosen.is_ok());
    assert!(absent.is_ok());
    assert_eq!(
        store.calls(),
        vec![StoreCall::Available; 3],
        "available only"
    );
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn an_existing_profile_never_asks_the_selection() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let absent = CountingKeyStore::new(Script::answering(Availability::Absent));
    drop(create_on(&absent, &path).unwrap());
    let present = CountingKeyStore::new(Script::present());

    let reopened = create_on(&present, &path).unwrap();

    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(present.count(is_available), 0);
}

#[test]
fn a_recovered_profile_is_t1() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    let device_id = DeviceId::new(2).unwrap();

    let recovered = with_key_store(&store, || {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            device_id,
            &crate::profile::environment::DraftEnvironment::for_open(),
        )
    })
    .unwrap();

    assert_eq!(
        recovered.key_protection().unwrap(),
        KeyProtection::OsKeychain
    );
    assert_eq!(t1_name_on_disk(&path), created_name(&store));
}

/// K5: what the explicit password-only choice does, row by row.
#[test]
fn the_explicit_password_only_choice_acts_only_on_a_refusal_before_a_write() {
    let mut prepare_temporary = Script::present();
    prepare_temporary.prepare = Some(LOCKED);
    let mut create_temporary = Script::present();
    create_temporary.create = Some(LOCKED);
    let rows: [(&str, Script, Option<KeyProtection>); 4] = [
        (
            "prepare Temporary",
            prepare_temporary,
            Some(KeyProtection::PasswordOnly),
        ),
        (
            "create Temporary",
            create_temporary,
            Some(KeyProtection::PasswordOnly),
        ),
        (
            "a healthy store",
            Script::present(),
            Some(KeyProtection::OsKeychain),
        ),
        (
            "no store",
            Script::answering(Availability::Absent),
            Some(KeyProtection::PasswordOnly),
        ),
    ];
    for (row, script, with_choice) in rows {
        let chosen = {
            let directory = tempfile::tempdir().unwrap();
            let path = database_path(&directory);
            let store = CountingKeyStore::new(script.clone());
            let profile = create_with_choice_on(
                &store,
                &path,
                FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
            );
            profile
                .ok()
                .map(|profile| profile.key_protection().unwrap())
        };
        assert_eq!(chosen, with_choice, "{row}: with the choice");
    }
}

#[test]
fn without_the_choice_a_refusal_before_a_write_is_temporary_and_writes_only_the_entry() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.create = Some(LOCKED);
    let store = CountingKeyStore::new(script);

    let refused = create_on(&store, &path).err().unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(listed(&path).map(|names| names.len()), Some(1));
    assert!(!sibling(&path, KEY_FILE).exists());
    assert!(!path.exists());
}

#[test]
fn a_record_refused_on_a_damaged_list_is_temporary_and_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let store = CountingKeyStore::new(Script::present());

    let refused = create_on(&store, &path).err().unwrap();
    let chosen = create_with_choice_on(
        &store,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListMalformed)
    ));
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(store.count(is_create), 0);
}

#[test]
fn an_unusable_stale_t1_locator_refuses_the_record_and_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(sibling(&path, T1_LOCATOR), b"left by a crash").unwrap();
    let store = CountingKeyStore::new(Script::present());

    let refused = create_on(&store, &path).err().unwrap();
    let chosen = create_with_choice_on(
        &store,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::StaleT1Locator)
    ));
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(store.count(is_create), 0, "no item is made over it");
}

/// ADR 0008 section 2.10: only a refusal the store names before it writes is
/// lowered by the choice; a list that cannot be written is an error, and no T2
/// key file is made over it.
#[test]
fn a_record_that_fails_on_the_disk_gives_no_t2_under_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let failed = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &OneWriteFails::new(Failure::RecordIo),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreError::Io(
            io::ErrorKind::StorageFull
        )))
    ));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert_eq!(store.count(is_create), 0);
}

#[test]
fn a_t1_key_file_write_refused_before_it_writes_lets_the_choice_give_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let files = OneWriteFails::new(Failure::ListLostAfterTheRecord);
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let refused = create_over(&store, &path, &files).err().unwrap();
    let chosen = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &OneWriteFails::new(Failure::ListLostAfterTheRecord),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptNotListed)
    ));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
}

#[test]
fn once_the_t1_key_file_write_began_the_choice_gives_no_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let failed = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &OneWriteFails::new(Failure::KeyFile),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreError::Io(_)))
    ));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert_eq!(store.count(is_remove), 0, "the sdk removes nothing");
}

/// K5, write phase (mutant m12): the key-file double of the test above fails
/// every key-file write, so a T2 fallback would fail with the same error and
/// hide itself. This one fails only the first, so a fallback would succeed.
#[test]
fn a_failed_t1_key_file_write_gives_no_t2_key_file_under_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let failed = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &OneWriteFails::new(Failure::FirstKeyFile),
            &Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer),
        )
    });

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreError::Io(_)))
    ));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert_eq!(store.count(is_remove), 0, "the sdk removes nothing");
}

/// K5, the class of a prepare failure (mutant n6): only a store that cannot
/// answer now is a refusal the choice lowers; a store that lost its key is not.
#[test]
fn a_store_that_answers_key_loss_to_the_name_request_is_not_lowered_by_the_choice() {
    for reason in [KeyLossReason::KeyMissing, KeyLossReason::KeyRejected] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let mut script = Script::present();
        script.prepare = Some(FactorSourceError::KeyLost(reason));
        let store = CountingKeyStore::new(script);

        let refused = create_with_choice_on(
            &store,
            &path,
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        )
        .err()
        .unwrap();

        assert_eq!(
            refused.key_store_class(),
            Some(KeyStoreClass::KeyLost),
            "{reason:?}"
        );
        assert!(!sibling(&path, KEY_FILE).exists(), "{reason:?}: no T2");
        assert_eq!(store.count(is_create), 0, "{reason:?}");
    }
}

// ---- the order and the crash points (K11 to K17, c1 to c5) ----------------------

#[test]
fn a_crash_after_the_record_before_create_item_leaves_a_listed_name_and_no_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheItem);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);
    // The record was durable before the store was asked (K11).
    assert_eq!(listed(&path), Some(vec![name.clone()]));
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    let mut later = Script::present();
    later.removals = vec![Ok(Removal::AbsentPending)];
    store.set_script(later);
    clean_up_at(&store, &path);
    assert_eq!(
        listed(&path),
        Some(vec![name.clone()]),
        "AbsentPending keeps it"
    );
    let mut final_answer = Script::present();
    final_answer.removals = vec![Ok(Removal::AbsentFinal)];
    store.set_script(final_answer);
    clean_up_at(&store, &path);
    assert_eq!(listed(&path), None, "AbsentFinal retires it");
}

#[test]
fn a_create_item_without_a_reply_leaves_an_item_the_next_clean_up_deletes() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheReply);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);
    assert_eq!(store.item_names(), vec![name.clone()]);
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
    assert_eq!(store.count(is_remove), 1);
    assert!(store.calls().contains(&StoreCall::Remove(name)));
}

#[test]
fn a_crash_after_create_before_the_wrap_leaves_an_item_the_next_clean_up_deletes() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.crash = Some(Crash::AtTheReadBack);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);
    assert!(!sibling(&path, KEY_FILE).exists());
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
    assert!(store.calls().contains(&StoreCall::Remove(name)));
}

#[test]
fn a_durable_wrap_with_its_name_still_listed_is_dropped_without_a_call() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let files = OneWriteFails::new(Failure::Retire);

    drop(create_over(&store, &path, &files).unwrap());
    let name = created_name(&store);
    assert_eq!(
        listed(&path),
        Some(vec![name.clone()]),
        "the retire write failed"
    );
    let reopened = open_on(&store, &path).unwrap();

    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::OsKeychain
    );
    assert_eq!(
        store.count(is_remove),
        0,
        "a live name is dropped, never removed"
    );
    assert_eq!(listed(&path), None);
    assert_eq!(store.item_names(), vec![name]);
}

#[test]
fn a_failed_rollback_removal_is_finished_by_the_next_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let mut script = Script::present();
    script.read_back = Some(FactorSourceError::Temporary(TemporaryReason::AdapterFault));
    script.removals = vec![Err(LOCKED)];
    let store = CountingKeyStore::new(script);

    assert!(create_on(&store, &path).is_err());
    let name = created_name(&store);
    assert_eq!(store.item_names(), vec![name.clone()], "the undo failed");
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
}

#[test]
fn a_failed_locator_or_key_file_write_keeps_the_entry_and_the_sdk_removes_nothing() {
    for files in [
        OneWriteFails::new(Failure::Locator),
        OneWriteFails::new(Failure::KeyFile),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = CountingKeyStore::new(Script::present());

        let failed = create_over(&store, &path, &files);
        let name = created_name(&store);

        assert!(matches!(
            failed,
            Err(ProfileError::Store(StoreError::Io(_)))
        ));
        assert_eq!(store.count(is_remove), 0, "the sdk removes nothing");
        assert_eq!(listed(&path), Some(vec![name.clone()]));
        clean_up_at(&store, &path);
        assert_eq!(
            store.item_names(),
            Vec::<Vec<u8>>::new(),
            "the next clean-up deletes it"
        );
        assert_eq!(listed(&path), None);
    }
}

/// A T1 key file linked beside the staging database of its creation, whose write
/// then reports a failure, is the leftover of that creation (spec section
/// 3.15.7, *Order*): the error arm clears it with its locator and the staging
/// database, lists its name with origin `0x02`, and the clean-up after the
/// clearing removes exactly that item, so the path is free for the next creation.
#[test]
fn a_key_file_linked_whose_write_reports_failure_is_cleared_and_its_item_removed_by_the_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let files = OneWriteFails::new(Failure::KeyFileAfterTheLink);

    let failed = create_over(&store, &path, &files);
    let name = created_name(&store);

    assert!(matches!(
        failed,
        Err(ProfileError::Store(StoreError::Io(_)))
    ));
    for suffix in [KEY_FILE, T1_LOCATOR, ".creating"] {
        assert!(!sibling(&path, suffix).exists(), "{suffix} is gone");
    }
    let removed: Vec<StoreCall> = store.calls().into_iter().filter(is_remove).collect();
    assert_eq!(removed, vec![StoreCall::Remove(name)], "only its own item");
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None, "its entry is retired");
}

// ---- the dispatch of an unlock (K22 to K29, K31) ---------------------------------

#[test]
fn a_t1_profile_reopens_with_password_and_factor() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let first_key = public_key_of(&create_on(&store, &path).unwrap());
    let name = created_name(&store);

    let reopened = open_on(&store, &path).unwrap();

    assert_eq!(public_key_of(&reopened), first_key);
    assert!(store.calls().contains(&StoreCall::RawOutput(name)));
    assert_eq!(
        store.count(is_available),
        1,
        "only the first run asks available"
    );
}

#[test]
fn a_wrong_password_and_a_wrong_factor_are_one_error() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let name = created_name(&store);
    let before = files_of(directory.path());

    let wrong_password = with_key_store(&store, || Profile::open(&path, b"another password"));
    store.overwrite_item(&name, [0x5a; 32]);
    let wrong_factor = open_on(&store, &path);

    for refused in [wrong_password, wrong_factor] {
        assert!(matches!(
            refused,
            Err(ProfileError::Protection(
                LocalProtectionError::WrongPasswordOrFactor
            ))
        ));
    }
    assert_eq!(files_of(directory.path()), before);
}

#[test]
fn a_temporary_store_at_unlock_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let before = files_of(directory.path());
    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    store.set_script(locked);

    let refused = open_on(&store, &path).err().unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn a_missing_item_at_unlock_is_key_loss_and_deletes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let before = files_of(directory.path());
    let mut missing = Script::present();
    missing.read_back = Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing));
    store.set_script(missing);

    let refused = open_on(&store, &path).err().unwrap();

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(store.count(is_remove), 0);
}

#[test]
fn an_unusable_locator_is_key_loss_and_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let locator = sibling(&path, T1_LOCATOR);
    let asked = store.calls().len();

    test_files::remove_file(&locator).unwrap();
    let missing = open_on(&store, &path).err().unwrap();
    test_files::write(&locator, [1, 0x20, 1, 2, 3]).unwrap();
    let wrong_kind = open_on(&store, &path).err().unwrap();

    for refused in [missing, wrong_kind] {
        assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    }
    assert_eq!(store.calls().len(), asked, "the store is asked nothing");
}

/// K27: a key file of a hardware kind is never read through the T1 store: this
/// build has no T0 adapter, so the unlock is `Temporary(WrongAdapter)` and the
/// store is asked nothing.
#[test]
fn a_hardware_wrap_is_wrong_adapter_and_never_read_through_the_t1_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let store = CountingKeyStore::new(Script::present());
    let (wrap, locator) = super::key_file_lock::hardware_wrap_and_locator();
    {
        let key_files =
            KeyFiles::with_kdf_cost(&path, &PlatformFiles, kdf_cost_of_this_build()).unwrap();
        let mut lock = ProfileLock::acquire(&path).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "plants a key file of a hardware kind, a store call with no product site in the sdk (card PS-959 K27)"
        )]
        let changed = key_files.change_kind(&mut lock, &wrap, Some(&locator), &store);
        assert_eq!(
            changed.unwrap(),
            pigeon_store::key_files::KindChanged::Complete
        );
    }

    let refused = open_on(&store, &path).err().unwrap();

    assert!(matches!(
        refused,
        ProfileError::Protection(LocalProtectionError::Factor(
            pigeon_crypto::factor::FactorError::Temporary(TemporaryReason::WrongAdapter)
        ))
    ));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn authorize_on_a_t1_profile_asks_the_factor() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let profile = create_on(&store, &path).unwrap();
    let name = created_name(&store);
    let read_backs = || store.count(|call| matches!(call, StoreCall::RawOutput(_)));
    let before = read_backs();

    let right = with_key_store(&store, || profile.authorize(PASSWORD.as_bytes()));
    let after_right = read_backs();
    let wrong = with_key_store(&store, || profile.authorize(b"another password"));
    let mut locked = Script::present();
    locked.read_back = Some(LOCKED);
    store.set_script(locked);
    let temporary = with_key_store(&store, || profile.authorize(PASSWORD.as_bytes()));

    assert!(right.is_ok());
    assert!(after_right > before, "the factor of {name:?} was asked");
    assert!(matches!(
        wrong,
        Err(ProfileError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    ));
    assert_eq!(
        temporary.err().unwrap().key_store_class(),
        Some(KeyStoreClass::Temporary)
    );
    assert_eq!(
        store.count(is_remove),
        0,
        "a confirmation cleans nothing up"
    );
}

// ---- the clean-up at an open and at a creation (O1 to O9, C1 to C4) -------------

/// A T2 profile at `path`, made with no store.
fn t2_profile(path: &Path) -> Profile {
    let absent = CountingKeyStore::new(Script::answering(Availability::Absent));
    create_on(&absent, path).unwrap()
}

#[test]
fn a_stray_listed_at_this_open_is_removed_at_this_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let stray = CountingKeyStore::name(7);
    let mut locator = vec![1, T1_KIND];
    locator.extend_from_slice(&stray);
    test_files::write(sibling(&path, T1_LOCATOR), &locator).unwrap();
    let store = CountingKeyStore::new(Script::present());
    store.plant_item(&stray, [0x11; 32]);

    drop(open_on(&store, &path).unwrap());

    assert_eq!(store.calls(), vec![StoreCall::Remove(stray)]);
    assert_eq!(listed(&path), None);
    assert!(!sibling(&path, T1_LOCATOR).exists());
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
}

/// O1 and O9 together (mutant m2, which runs a clean-up before the stale
/// locators are listed): one open asks the store once for each name the list
/// held and once for the stray it lists at this open, never twice.
#[test]
fn an_open_asks_for_each_listed_name_once_the_stray_of_this_open_included() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 1);
    drop(create_with_choice_on(
        &pending,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ));
    assert_eq!(kind_on_disk(&path), T2_KIND);
    let inherited = listed(&path).unwrap();
    let stray = CountingKeyStore::name(7);
    let mut locator = vec![1, T1_KIND];
    locator.extend_from_slice(&stray);
    test_files::write(sibling(&path, T1_LOCATOR), &locator).unwrap();
    let store = CountingKeyStore::new(answering_pending());

    drop(open_on(&store, &path).unwrap());

    let mut asked = inherited;
    asked.push(stray);
    for name in &asked {
        assert_eq!(
            store.count(|call| *call == StoreCall::Remove(name.clone())),
            1,
            "one removal asked per name"
        );
    }
    assert_eq!(store.count(is_remove), asked.len(), "and no other name");
}

#[test]
fn an_open_with_no_attempt_list_asks_the_store_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let store = CountingKeyStore::new(Script::present());

    drop(open_on(&store, &path).unwrap());

    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn a_t2_profile_with_an_inherited_list_is_cleaned_through_the_os_keychain_source() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 2);
    let left = listed(&path).unwrap();
    drop(create_with_choice_on(
        &pending,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ));
    assert_eq!(kind_on_disk(&path), T2_KIND);
    let store = CountingKeyStore::new(Script::present());

    drop(open_on(&store, &path).unwrap());

    let removed: Vec<StoreCall> = left.into_iter().map(StoreCall::Remove).collect();
    assert!(removed.iter().all(|call| store.calls().contains(call)));
    assert_eq!(listed(&path), None);
}

#[test]
fn a_refused_open_runs_no_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let list_before = std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap();
    let store = CountingKeyStore::new(Script::present());

    let wrong_password = with_key_store(&store, || Profile::open(&path, b"another password"));
    let other_account = with_key_store(&store, || {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
    });

    assert!(wrong_password.is_err());
    assert!(matches!(other_account, Err(ProfileError::AccountMismatch)));
    assert_eq!(store.count(is_remove), 0);
    assert_eq!(
        std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap(),
        list_before
    );
}

#[test]
fn a_clean_up_failure_never_fails_the_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let mut failing = Script::present();
    failing.removals = vec![Err(LOCKED)];
    let store = CountingKeyStore::new(failing);

    // The first handle holds the profile lock: it is dropped before the second open.
    let opened = open_on(&store, &path).map(drop);
    test_files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let over_a_damaged_list = open_on(&store, &path);

    assert!(opened.is_ok());
    assert!(
        over_a_damaged_list.is_ok(),
        "{:?}",
        over_a_damaged_list.as_ref().err()
    );
    assert_eq!(store.count(is_remove), 1, "the first error stops the run");
}

#[test]
fn a_refused_t1_open_runs_no_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = leave_pending_entries(&path, 1);
    store.set_script(answering_pending());
    drop(create_on(&store, &path).unwrap());
    let name = t1_name_on_disk(&path);
    let list_before = std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap();
    let removals_before = store.count(is_remove);

    store.overwrite_item(&name, [0x5a; 32]);
    let wrong_factor = open_on(&store, &path);

    assert!(matches!(
        wrong_factor,
        Err(ProfileError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    ));
    assert_eq!(store.count(is_remove), removals_before);
    assert_eq!(
        std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap(),
        list_before
    );
}

#[test]
fn a_clean_up_failure_warns_only_the_class_and_the_counts() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 1);
    let name = listed(&path).unwrap().remove(0);
    drop(t2_profile(&path));
    let mut failing = Script::present();
    failing.removals = vec![Err(LOCKED)];
    pending.set_script(failing);
    let capture = Capture::install();

    // The first handle holds the profile lock: it is dropped before the second open.
    let opened = open_on(&pending, &path).map(drop);
    test_files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let over_a_damaged_list = open_on(&pending, &path);

    assert!(opened.is_ok());
    assert!(
        over_a_damaged_list.is_ok(),
        "{:?}",
        over_a_damaged_list.as_ref().err()
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    capture.assert_prints_none_of(&item_name_watch(&name));
    capture.assert_prints_none_of(&profile_secrets());
    for warning in &warnings {
        assert!(!warning.contains("pigeon-swarm-t1"), "{warning}");
        assert!(!warning.contains('/'), "{warning}");
    }
}

/// ADR 0008 section 2.10: the warning of a failed clean-up names the class and the
/// counts only. A T1 profile has the item name live in its locator, so a warning
/// that holds the name in any form (UTF-8, hex, decimal bytes), whole or cut to
/// its first bytes, is refused.
#[test]
fn a_clean_up_failure_on_a_t1_profile_warns_without_the_item_name_in_any_form() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on(&store, &path).unwrap());
    let name = created_name(&store);
    test_files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let capture = Capture::install();

    let opened = open_on(&store, &path);

    assert!(opened.is_ok(), "{:?}", opened.as_ref().err());
    assert_eq!(capture.warnings().len(), 1, "{:?}", capture.warnings());
    capture.assert_prints_none_of(&item_name_watch(&name));
}

#[test]
fn the_open_clean_up_never_asks_available() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    drop(open_on(&store, &path).unwrap());

    assert_eq!(store.count(is_available), 0);
    assert_eq!(
        store.count(is_remove),
        1,
        "Absent is not asked: the list is cleaned"
    );
}

#[test]
fn the_clean_up_counts_per_flow() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    // One entry the store keeps answering AbsentPending for: each run asks it once.
    let pending = leave_pending_entries(&path, 1);
    let runs = || pending.count(is_remove);
    let at_start = runs();

    let mut answering = Script::present();
    answering.removals = vec![Ok(Removal::AbsentPending); 64];
    pending.set_script(answering);
    let created = create_on(&pending, &path).unwrap();
    let after_t1_creation = runs();
    let authorized = with_key_store(&pending, || created.authorize(PASSWORD.as_bytes()));
    let after_authorize = runs();
    drop(created);
    drop(open_on(&pending, &path).unwrap());
    let after_open = runs();

    assert!(authorized.is_ok());
    assert_eq!(
        after_t1_creation - at_start,
        1,
        "T1 creation: one run before the record"
    );
    assert_eq!(after_authorize, after_t1_creation, "authorize: none");
    assert_eq!(after_open - after_authorize, 1, "open: one");
}

#[test]
fn a_t1_creation_cleans_the_inherited_list_before_it_records() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    let inherited = listed(&path).unwrap().remove(0);
    let store = CountingKeyStore::new(Script::present());

    drop(create_on(&store, &path).unwrap());

    let calls = store.calls();
    let removed = calls
        .iter()
        .position(|call| *call == StoreCall::Remove(inherited.clone()))
        .unwrap();
    let prepared = calls.iter().position(is_prepare).unwrap();
    assert!(removed < prepared, "clean-up, then prepare");
    assert_eq!(listed(&path), None);
}

#[test]
fn a_t2_creation_asks_no_removal() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));

    let created = create_on(&store, &path).unwrap();

    assert_eq!(
        created.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(store.calls(), vec![StoreCall::Available]);
}

#[test]
fn a_full_list_the_clean_up_cannot_empty_is_temporary_and_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 8);
    let mut answering = Script::present();
    answering.removals = vec![Ok(Removal::AbsentPending); 64];
    pending.set_script(answering);

    let refused = create_on(&pending, &path).err().unwrap();
    let chosen = create_with_choice_on(
        &pending,
        &path,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(matches!(
        refused,
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListFull)
    ));
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(
        chosen.unwrap().key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert_eq!(listed(&path).map(|names| names.len()), Some(8));
}

#[test]
fn a_failed_t1_creation_asks_the_store_no_removal_from_the_sdk() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());

    let failed = create_over(&store, &path, &OneWriteFails::new(Failure::KeyFile));

    assert!(failed.is_err());
    assert_eq!(store.count(is_remove), 0);
    assert_eq!(
        store.item_names().len(),
        1,
        "the entry names it for the next clean-up"
    );
}

/// R1: a recovery whose registration failed discards its new T1 profile
/// (`recovery::discard`): the store is asked to remove exactly the name the
/// creation made, the attempt list ends absent and no T1 locator stays, so no
/// item is left that no file names.
#[test]
fn a_discarded_t1_recovery_leaves_no_unnamed_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    let recovered = with_key_store(&store, || {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            DeviceId::new(2).unwrap(),
            &crate::profile::environment::DraftEnvironment::for_open(),
        )
    })
    .unwrap();
    let name = created_name(&store);

    crate::recovery::discard::discard_through(recovered, &PlatformFiles, &store);

    let removed: Vec<StoreCall> = store
        .calls()
        .into_iter()
        .filter(|call| matches!(call, StoreCall::Remove(_)))
        .collect();
    assert_eq!(removed, vec![StoreCall::Remove(name)]);
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert!(!sibling(&path, ATTEMPT_LIST).exists(), "the list is absent");
    assert!(!sibling(&path, T1_LOCATOR).exists(), "no T1 locator stays");
    assert!(!path.exists(), "the database is gone");
}

/// O8: a handle that holds no profile lock (the play of a second process in a
/// unit test) cleans nothing at its open: the store is asked no removal and the
/// attempt list stays as it was.
#[test]
fn a_handle_without_the_lock_cleans_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let _pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    let list_before = std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap();
    let store = CountingKeyStore::new(Script::present());

    let shared = Profile::sharing_the_file(|| open_on(&store, &path));

    assert!(shared.is_ok());
    assert_eq!(store.count(is_remove), 0);
    assert_eq!(
        std::fs::read(sibling(&path, ATTEMPT_LIST)).unwrap(),
        list_before
    );
}

// ---- the clearing of an incomplete creation at a creation (spec section 3.15.7) ----

/// Leaves at `path` a creation under `store` that stopped before its rename: the
/// profile is made and closed, and its database moved back to the staging name
/// `<db>.creating`, beside its key file. Returns the bytes of that key file.
fn plant_a_creation_stopped_before_its_rename(store: &CountingKeyStore, path: &Path) -> Vec<u8> {
    drop(create_on(store, path).unwrap());
    test_files::rename(path, sibling(path, ".creating")).unwrap();
    std::fs::read(sibling(path, KEY_FILE)).unwrap()
}

/// A creation at a path where an earlier creation stopped after its key file
/// clears that key file with its staging database and creates, on both tiers and
/// in both creation modes (an identity, `OpenOrCreate`; a recovery, `CreateNew`):
/// the new key file is another one, the staging database is gone, the profile
/// opens again, and on T1 the item of the old key file is retired by the clean-up
/// after the clearing.
#[test]
fn a_creation_clears_an_incomplete_creation_and_creates() {
    let tiers = [
        ("T1", Script::present()),
        ("T2", Script::answering(Availability::Absent)),
    ];
    for (tier, script) in tiers {
        for recovery in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = database_path(&directory);
            let store = CountingKeyStore::new(script.clone());
            let old_key_file = plant_a_creation_stopped_before_its_rename(&store, &path);
            let old_items = store.item_names();
            let seed = crate::test_seed::from_provisioning(SEED).unwrap();

            let created = with_key_store(&store, || {
                if recovery {
                    Profile::create_with_seed_as_device(
                        &path,
                        PASSWORD.as_bytes(),
                        &seed,
                        DeviceId::new(2).unwrap(),
                        &crate::profile::environment::DraftEnvironment::for_open(),
                    )
                } else {
                    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
                }
            });

            let case = format!("{tier}, recovery {recovery}");
            assert!(created.is_ok(), "{case}: {:?}", created.err());
            drop(created);
            assert_ne!(
                std::fs::read(sibling(&path, KEY_FILE)).unwrap(),
                old_key_file,
                "{case}"
            );
            assert!(!sibling(&path, ".creating").exists(), "{case}");
            for old in &old_items {
                assert!(
                    !store.item_names().contains(old),
                    "{case}: the old item is retired"
                );
            }
            assert!(open_on(&store, &path).is_ok(), "{case}");
        }
    }
}

/// A creation while another handle holds the profile lock (a creation in flight,
/// or an open profile) stops before any clearing: every file of the incomplete
/// creation at the path stays byte for byte.
#[test]
fn a_creation_while_another_handle_holds_the_lock_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    plant_a_creation_stopped_before_its_rename(&store, &path);
    let before = files_of(directory.path());
    let held = ProfileLock::acquire(&path).unwrap();

    let refused = create_on(&store, &path);

    assert!(
        matches!(refused, Err(ProfileError::AlreadyOpen)),
        "{:?}",
        refused.err()
    );
    assert_eq!(files_of(directory.path()), before);
    drop(held);
}

/// A clearing refused before any removal (a key file whose database moved away)
/// runs no clean-up: an entry the store would be asked about stays unasked, and
/// every file stays byte for byte.
#[test]
fn a_clearing_refused_before_any_removal_runs_no_clean_up() {
    let (directory, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    test_files::rename(&path, elsewhere.path().join("profile.db")).unwrap();
    let (before, asked) = (files_of(directory.path()), pending.count(is_remove));

    let refused = create_on(&pending, &path);

    assert!(
        matches!(refused, Err(ProfileError::Store(StoreError::DatabaseFile))),
        "{:?}",
        refused.err()
    );
    assert_eq!(pending.count(is_remove), asked, "no clean-up ran");
    assert_eq!(files_of(directory.path()), before);
}

/// The clean-up runs once after the clearing of a creation, also after a
/// clearing that failed once its key file went: the one pending entry is asked
/// exactly once either way. The failed clearing refuses the creation and keeps
/// the staging database.
#[test]
fn a_creation_runs_the_clean_up_once_after_its_clearing_also_a_failed_one() {
    for failing in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let pending = leave_pending_entries(&path, 1);
        let mut kept = Script::answering(Availability::Absent);
        kept.removals = vec![Ok(Removal::AbsentPending); 64];
        pending.set_script(kept);
        plant_a_creation_stopped_before_its_rename(&pending, &path);
        assert_eq!(listed(&path).map(|names| names.len()), Some(1));
        let asked = pending.count(is_remove);
        let staging_fails = OneWriteFails::new(Failure::StagingRemoval);
        let files: &dyn FileSystem = if failing {
            &staging_fails
        } else {
            &PlatformFiles
        };

        let created = create_over(&pending, &path, files);

        assert_eq!(pending.count(is_remove) - asked, 1, "failing {failing}");
        if failing {
            assert!(
                matches!(created, Err(ProfileError::Store(StoreError::Io(_)))),
                "{:?}",
                created.err()
            );
            assert!(
                !sibling(&path, KEY_FILE).exists(),
                "the key file went first"
            );
            assert!(
                sibling(&path, ".creating").exists(),
                "the staging database is kept"
            );
        } else {
            assert!(created.is_ok(), "{:?}", created.err());
        }
    }
}
