// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures that every part of the key-protection tests shares: the kind and
//! suffix constants, the counting-store entry points, and the file system that
//! fails exactly one write.

use super::*;
use crate::profile::environment::DraftEnvironment;

/// The kind byte of tier T1, `os-keychain` (ADR 0008 section 2.8).
pub(super) const T1_KIND: u8 = 0x10;
/// The kind byte of tier T2, `none`.
pub(super) const T2_KIND: u8 = 0x20;

pub(super) const LOCKED: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::StoreLocked);

pub(super) fn is_available(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Available)
}

pub(super) fn is_prepare(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Prepare)
}

pub(super) fn is_create(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Create(_))
}

pub(super) fn is_remove(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Remove(_))
}

/// The suffix of the key file beside the database (ADR 0008 section 2.10).
pub(super) const KEY_FILE: &str = ".rootkey";
/// The suffix of the T1 locator, `<db>.locator-10`.
pub(super) const T1_LOCATOR: &str = ".locator-10";
/// The suffix of the T1 attempt list.
pub(super) const ATTEMPT_LIST: &str = ".t1-attempts";

/// The file beside the database at `path` that `suffix` names.
pub(super) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

/// The kind byte of the key file at `path`.
pub(super) fn kind_on_disk(path: &Path) -> u8 {
    KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())
        .unwrap()
        .read_for_unlock()
        .unwrap()
        .0
        .factor_kind()
}

/// The payload of the T1 locator of the key file at `path`.
pub(super) fn t1_name_on_disk(path: &Path) -> Vec<u8> {
    let (_, locator) = KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())
        .unwrap()
        .read_for_unlock()
        .unwrap();
    locator.unwrap().payload().to_vec()
}

/// The names the attempt list at `path` holds, or `None` without a list.
pub(super) fn listed(path: &Path) -> Option<Vec<Vec<u8>>> {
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
pub(super) fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    file_names(directory)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

pub(super) fn create_on(store: &CountingKeyStore, path: &Path) -> Result<Profile, ProfileError> {
    with_key_store(store, || {
        Profile::open_or_create(path, PASSWORD.as_bytes(), SEED)
    })
}

pub(super) fn create_choosing_on(
    store: &CountingKeyStore,
    path: &Path,
    choice: FirstRunChoice,
) -> Result<Profile, ProfileError> {
    with_key_store(store, || {
        Profile::open_or_create_in(
            path,
            PASSWORD.as_bytes(),
            SEED,
            &DraftEnvironment::for_open().with_first_run_choice(choice),
        )
    })
}

pub(super) fn open_on(store: &CountingKeyStore, path: &Path) -> Result<Profile, ProfileError> {
    with_key_store(store, || {
        Profile::open_existing_in(path, PASSWORD.as_bytes(), &DraftEnvironment::for_open())
    })
}

/// Opens a new profile over `files`, under `store`.
pub(super) fn create_over(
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
pub(super) fn clean_up_at(store: &CountingKeyStore, path: &Path) {
    with_key_store(store, || {
        let files =
            KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build()).unwrap();
        let mut lock = ProfileLock::acquire(path).unwrap();
        clean_up_under_lock(&files, &mut lock, &Environment::for_open());
    });
}

/// A T1 creation that a scripted crash stops: the panic is caught here, so no
/// step after it runs, and the profile lock is released by the unwinding.
pub(super) fn crash_a_creation(store: &CountingKeyStore, path: &Path) {
    let crashed = catch_unwind(AssertUnwindSafe(|| create_on(store, path)));
    assert!(crashed.is_err(), "the scripted crash did not happen");
}

/// The name of the one item `store` was asked to create.
pub(super) fn created_name(store: &CountingKeyStore) -> Vec<u8> {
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
pub(super) fn leave_pending_entries(path: &Path, count: usize) -> CountingKeyStore {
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
pub(super) fn answering_pending() -> Script {
    let mut script = Script::present();
    script.removals = vec![Ok(Removal::AbsentPending); 64];
    script
}

/// The one write a [`OneWriteFails`] fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Failure {
    /// The write of the T1 locator fails before it writes.
    Locator,
    /// The exclusive write of the key file fails before it writes.
    KeyFile,
    /// Another creator's key file is found by the exclusive write: nothing is
    /// written.
    KeyFileTaken,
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
    /// [`Self::ListLostAfterTheRecord`] and, from the record of the attempt on,
    /// [`Self::StagingRemoval`]: the refused T1 key file leaves its staging
    /// database behind, while the removal of a stale one before the creation works.
    ListLostAndStagingStays,
}

/// The file system of the platform with one scripted failure.
pub(super) struct OneWriteFails {
    failure: Failure,
    recorded: AtomicBool,
    key_file_refused: AtomicBool,
}

impl OneWriteFails {
    pub(super) const fn new(failure: Failure) -> Self {
        Self {
            failure,
            recorded: AtomicBool::new(false),
            key_file_refused: AtomicBool::new(false),
        }
    }
}

pub(super) fn is_sibling(target: &KeyFileTarget<'_>, file: SiblingFile) -> bool {
    target.role() == TargetRole::Sibling(file)
}

impl FileOverrides for OneWriteFails {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let is_list = path.to_string_lossy().ends_with(ATTEMPT_LIST);
        if is_list
            && matches!(
                self.failure,
                Failure::ListLostAfterTheRecord | Failure::ListLostAndStagingStays
            )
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
        if key_file && self.failure == Failure::KeyFileTaken {
            return Err(io::ErrorKind::AlreadyExists.into());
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
        let staging_stays = self.failure == Failure::StagingRemoval
            || (self.failure == Failure::ListLostAndStagingStays
                && self.recorded.load(Ordering::SeqCst));
        if staging_stays && is_sibling(&target, SiblingFile::Staging) {
            return Err(io::Error::other(
                "the staging database could not be removed",
            ));
        }
        PlatformFiles.remove(target)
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
}

/// A T2 profile at `path`, made with no store.
pub(super) fn t2_profile(path: &Path) -> Profile {
    let absent = CountingKeyStore::new(Script::answering(Availability::Absent));
    create_on(&absent, path).unwrap()
}
