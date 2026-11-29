// SPDX-License-Identifier: AGPL-3.0-only
//! The creation of a profile and an incomplete creation at its path (card
//! PS-1490, holder note SL-HOLD-PS1490 R4, R6 and R7): a key file goes only
//! beside the staging database of its own creation, so a creation that stopped
//! after its key file leaves a path the next creation takes, and a key file
//! whose database the user moved away is never removed, by any entry.
//!
//! Real files under a real profile lock, the real Argon2id at the test cost and
//! real `SQLCipher` databases; the T1 store is the counting store of
//! `test_environment`. A file-system double is used only to watch or fail one
//! step.

use std::sync::{Mutex, atomic::AtomicBool};

use pigeon_platform::keystore::Availability;

use super::super::{
    FirstRunChoice,
    environment::DraftEnvironment,
    test_environment::{CountingKeyStore, Script, StoreCall, with_key_store},
};
use super::*;

/// The tier of the profile a test plants (ADR 0008 section 2.3).
#[derive(Debug, Clone, Copy)]
enum Tier {
    /// T1: the OS credential store answers.
    OsKeychain,
    /// T2: no store, password only.
    PasswordOnly,
}

const TIERS: [Tier; 2] = [Tier::OsKeychain, Tier::PasswordOnly];

/// The counting store that makes a first run select `tier`.
fn store_for(tier: Tier) -> CountingKeyStore {
    CountingKeyStore::new(match tier {
        Tier::OsKeychain => Script::present(),
        Tier::PasswordOnly => Script::answering(Availability::Absent),
    })
}

fn is_remove(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Remove(_))
}

fn seed() -> Seed {
    crate::test_seed::from_provisioning(SEED).unwrap()
}

/// `<db><suffix>`, by the names of ADR 0008 section 2.10.
fn sibling_of(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The name and bytes of every file in `directory` but the lock sidecar.
fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    file_names(directory)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

/// Creates a profile at `database` under `store`, closes it, and moves its
/// database into `elsewhere`: what a user who moved the database away (a
/// backup, a clean-up, a sync tool) leaves at the path. Returns where the
/// database went.
fn plant_a_profile_whose_database_moved_away(
    store: &CountingKeyStore,
    database: &Path,
    elsewhere: &Path,
) -> PathBuf {
    drop(
        with_key_store(store, || {
            Profile::open_or_create(database, PASSWORD.as_bytes(), SEED)
        })
        .unwrap(),
    );
    let moved = elsewhere.join("profile.db");
    test_files::rename(database, &moved).unwrap();
    moved
}

/// Creates a T2 profile at `database`, closes it, and moves its database back
/// to the staging name `<db>.creating`: the key file beside the complete
/// staging database of its own creation, as a creation that stopped before its
/// rename leaves it.
fn plant_an_incomplete_creation(database: &Path) {
    drop(Profile::open_or_create(database, PASSWORD.as_bytes(), SEED).unwrap());
    test_files::rename(database, sibling_of(database, ".creating")).unwrap();
    assert!(sibling_of(database, ".rootkey").is_file());
}

// ---- a database the user moved away (finding F1, holder note R1) --------------

/// H6: every creation entry and the check before it answer as today beside a
/// key file whose database moved away, and remove nothing: not the key file,
/// not a locator, not the attempt list, not the T1 item. The moved database
/// opens again once it is back.
#[test]
fn a_creation_beside_a_key_file_whose_database_moved_away_keeps_every_file() {
    for tier in TIERS {
        let (directory, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let path = database_path(&directory);
        let store = store_for(tier);
        let moved = plant_a_profile_whose_database_moved_away(&store, &path, elsewhere.path());
        let (before, items) = (files_of(directory.path()), store.item_names());

        let identity = with_key_store(&store, || {
            Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        });
        let recovery = with_key_store(&store, || {
            Profile::create_with_seed_as_device(
                &path,
                PASSWORD.as_bytes(),
                &seed(),
                DeviceId::new(2).unwrap(),
                &DraftEnvironment::for_open(),
            )
        });
        let check = with_key_store(&store, || {
            Profile::check_new_in(
                &path,
                PASSWORD.as_bytes(),
                &DraftEnvironment::for_open()
                    .with_first_run_choice(FirstRunChoice::FollowSelection),
            )
        });

        assert!(
            matches!(identity, Err(ProfileError::Store(StoreError::DatabaseFile))),
            "{tier:?}: {:?}",
            identity.err()
        );
        assert!(
            matches!(recovery, Err(ProfileError::AlreadyExists)),
            "{tier:?}: {:?}",
            recovery.err()
        );
        assert!(
            matches!(check, Err(ProfileError::AlreadyExists)),
            "{tier:?}: {check:?}"
        );
        assert_eq!(files_of(directory.path()), before, "{tier:?}");
        assert_eq!(store.item_names(), items, "{tier:?}");
        assert_eq!(store.count(is_remove), 0, "{tier:?}");
        test_files::rename(&moved, &path).unwrap();
        let reopened = with_key_store(&store, || {
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &DraftEnvironment::for_open())
        });
        assert!(reopened.is_ok(), "{tier:?}: {:?}", reopened.err());
    }
}

// ---- the modes that never clear (holder note R7) ---------------------------------

/// An open of an existing profile never clears and never reads the key file of an incomplete
/// creation: it refuses it as its own class, and every file stays byte for byte. Only the
/// creation modes clear (spec section 3.15.7, *Clearing order*; ADR 0025 R19).
#[test]
fn an_existing_open_refuses_an_incomplete_creation_and_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    plant_an_incomplete_creation(&path);
    let before = files_of(directory.path());

    let existing =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &DraftEnvironment::for_open());

    assert!(
        matches!(existing, Err(ProfileError::IncompleteCreation)),
        "{:?}",
        existing.err()
    );
    assert_eq!(files_of(directory.path()), before);
}

/// The same refusal for the open of an interrupted recovery, which never creates either.
#[test]
fn an_unconfirmed_open_refuses_an_incomplete_creation_and_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    plant_an_incomplete_creation(&path);
    let before = files_of(directory.path());

    let unconfirmed = Profile::open_unconfirmed_with_seed(
        &path,
        PASSWORD.as_bytes(),
        &seed(),
        &DraftEnvironment::for_open(),
    );

    assert!(
        matches!(unconfirmed, Err(ProfileError::IncompleteCreation)),
        "{:?}",
        unconfirmed.err()
    );
    assert_eq!(files_of(directory.path()), before);
}

/// Key-file bytes that decode to nothing beside a regular staging file: the refusal comes from
/// the files alone, before the key file is read, so no decode error and no Argon2id.
#[test]
fn the_refusal_comes_before_the_key_file_is_read() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    test_files::write(sibling_of(&path, ".rootkey"), b"not a key file").unwrap();
    test_files::write(sibling_of(&path, ".creating"), b"a staging database").unwrap();
    let before = files_of(directory.path());

    let existing =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &DraftEnvironment::for_open());

    assert!(
        matches!(existing, Err(ProfileError::IncompleteCreation)),
        "{:?}",
        existing.err()
    );
    assert_eq!(files_of(directory.path()), before);
}

/// H9: the check before a creation takes no lock, so it only reads: at an
/// incomplete creation it answers as for a free path and removes nothing. The
/// creation decides again under its own lock.
#[test]
fn checking_a_new_profile_at_an_incomplete_creation_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    plant_an_incomplete_creation(&path);
    let before = files_of(directory.path());

    let checked = Profile::check_new_in(
        &path,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open().with_first_run_choice(FirstRunChoice::FollowSelection),
    );

    assert!(checked.is_ok(), "{checked:?}");
    assert_eq!(files_of(directory.path()), before);
}

/// The negative control of the refusal of an incomplete creation by the modes that never
/// create: beside a key file whose database moved away the open answers as before and every
/// file stays byte for byte.
#[test]
fn an_existing_open_beside_a_database_moved_away_reports_as_before() {
    let (directory, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let path = database_path(&directory);
    let store = store_for(Tier::PasswordOnly);
    plant_a_profile_whose_database_moved_away(&store, &path, elsewhere.path());
    let before = files_of(directory.path());

    let existing = with_key_store(&store, || {
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &DraftEnvironment::for_open())
    });
    let unconfirmed = with_key_store(&store, || {
        Profile::open_unconfirmed_with_seed(
            &path,
            PASSWORD.as_bytes(),
            &seed(),
            &DraftEnvironment::for_open(),
        )
    });

    assert!(
        matches!(existing, Err(ProfileError::Store(StoreError::DatabaseFile))),
        "{:?}",
        existing.err()
    );
    assert!(
        matches!(
            unconfirmed,
            Err(ProfileError::Store(StoreError::DatabaseFile))
        ),
        "{:?}",
        unconfirmed.err()
    );
    assert_eq!(files_of(directory.path()), before);
}

// ---- the create order (finding F2, holder note R4) -------------------------------

/// The real file system that writes down, at every write of the key file and of
/// the T1 locator, whether the staging database was a regular file then.
struct WatchesTheStaging {
    staging: PathBuf,
    seen: Mutex<Vec<(&'static str, bool)>>,
}

impl WatchesTheStaging {
    fn at(database: &Path) -> Self {
        Self {
            staging: sibling_of(database, ".creating"),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn write_down(&self, written: &'static str) {
        let staging_is_there = std::fs::metadata(&self.staging).is_ok_and(|entry| entry.is_file());
        self.seen.lock().unwrap().push((written, staging_is_there));
    }

    fn seen(&self) -> Vec<(&'static str, bool)> {
        self.seen.lock().unwrap().clone()
    }
}

impl FileSystem for WatchesTheStaging {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::Locator(0x10)) {
            self.write_down("the T1 locator");
        }
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.write_down("the key file");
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

/// H10: on both tiers the key file (and on T1 its locator before it) is
/// written only once the staging database of the creation is a regular file,
/// so a creation stopped at any point never leaves a key file without its
/// marker.
#[test]
fn a_creation_writes_its_key_file_only_beside_its_staging_database() {
    for (tier, expected) in [
        (
            Tier::OsKeychain,
            vec![("the T1 locator", true), ("the key file", true)],
        ),
        (Tier::PasswordOnly, vec![("the key file", true)]),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = store_for(tier);
        let watching = WatchesTheStaging::at(&path);

        let created = with_key_store(&store, || {
            Profile::open_in(
                &path,
                PASSWORD.as_bytes(),
                &seed(),
                &watching,
                &Environment::for_open(),
            )
        });

        assert!(created.is_ok(), "{tier:?}: {:?}", created.err());
        assert_eq!(watching.seen(), expected, "{tier:?}");
    }
}

// ---- the error arm of a creation (holder note R6) --------------------------------

/// The one step a [`FailsOnce`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OneFailure {
    /// The promotion of the staging database fails before it renames.
    PromotionBeforeTheRename,
    /// The promotion renames, then fails as a failed directory sync would.
    PromotionAfterTheRename,
    /// The exclusive write of the key file links it, then fails as a failed
    /// directory sync would.
    KeyFileAfterTheLink,
}

/// The real file system that fails one step once.
struct FailsOnce {
    failure: OneFailure,
    failed: AtomicBool,
}

impl FailsOnce {
    const fn new(failure: OneFailure) -> Self {
        Self {
            failure,
            failed: AtomicBool::new(false),
        }
    }

    /// Whether `step` fails now: the first time only.
    fn fails(&self, step: OneFailure) -> bool {
        self.failure == step && !self.failed.swap(true, Ordering::SeqCst)
    }
}

impl FileSystem for FailsOnce {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        let key_file = target.role() == TargetRole::Sibling(SiblingFile::KeyFile);
        PlatformFiles.create_new_atomically(target, bytes)?;
        if key_file && self.fails(OneFailure::KeyFileAfterTheLink) {
            return Err(io::Error::other("the directory could not be synced"));
        }
        Ok(())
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
        if self.fails(OneFailure::PromotionBeforeTheRename) {
            return Err(io::Error::other("the rename failed"));
        }
        PlatformFiles.promote_staging(promotion)?;
        if self.fails(OneFailure::PromotionAfterTheRename) {
            return Err(io::Error::other("the directory could not be synced"));
        }
        Ok(())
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

/// A T2 creation at `path` over `files`.
fn create_over(path: &Path, files: &dyn FileSystem) -> Result<Profile, ProfileError> {
    Profile::open_in(
        path,
        PASSWORD.as_bytes(),
        &seed(),
        files,
        &Environment::for_open(),
    )
}

/// The creation after a failed one at `path` succeeds and its profile opens
/// again with the password alone.
fn assert_the_next_creation_takes(path: &Path, failure: OneFailure) {
    let next = Profile::open_or_create(path, PASSWORD.as_bytes(), SEED);
    assert!(next.is_ok(), "{failure:?}: {:?}", next.err());
    drop(next);
    let reopened =
        Profile::open_existing_in(path, PASSWORD.as_bytes(), &DraftEnvironment::for_open());
    assert!(reopened.is_ok(), "{failure:?}: {:?}", reopened.err());
}

/// H11: a creation whose promotion fails before the rename clears its own key
/// file with its staging database (the one clearing, under the lock it holds),
/// so the next creation at the path succeeds; removing the staging database
/// alone would strand the key file.
#[test]
fn a_creation_whose_promotion_fails_leaves_a_path_the_next_creation_takes() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let failure = OneFailure::PromotionBeforeTheRename;

    let failed = create_over(&path, &FailsOnce::new(failure));

    assert!(
        matches!(failed, Err(ProfileError::Store(StoreError::Io(_)))),
        "{:?}",
        failed.err()
    );
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
    assert_the_next_creation_takes(&path, failure);
}

/// H11, the key-file half of R6: a failure after the key file was linked and
/// before the promotion returned takes the same error arm.
#[test]
fn a_creation_whose_key_file_write_fails_after_its_link_leaves_a_path_the_next_creation_takes() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let failure = OneFailure::KeyFileAfterTheLink;

    let failed = create_over(&path, &FailsOnce::new(failure));

    assert!(
        matches!(failed, Err(ProfileError::Store(StoreError::Io(_)))),
        "{:?}",
        failed.err()
    );
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
    assert_the_next_creation_takes(&path, failure);
}

/// H11, the bound of R6: once the rename moved the staging database onto the
/// path, the database is there, so the error arm's clearing refuses and the key
/// file beside it still opens it.
#[test]
fn a_creation_whose_promotion_fails_after_the_rename_keeps_a_profile_that_opens() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let failed = create_over(&path, &FailsOnce::new(OneFailure::PromotionAfterTheRename));

    assert!(
        matches!(failed, Err(ProfileError::Store(StoreError::Io(_)))),
        "{:?}",
        failed.err()
    );
    assert_eq!(
        file_names(directory.path()),
        ["profile.db", "profile.db.rootkey"]
    );
    let reopened =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &DraftEnvironment::for_open());
    assert!(reopened.is_ok(), "{:?}", reopened.err());
}
