// SPDX-License-Identifier: AGPL-3.0-only
//! The staged creation of a new profile (`key_protection::staged`), through the
//! one entry the creation of the identity and of a recovery calls
//! (`write_new_key_files`): one test per step that can fail, each run on T1 and on T2,
//! proves what the undoing leaves at the path. Real files, real keys, the real
//! `SQLCipher` database; a file-system double fails exactly one step.

use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_crypto::{device::DeviceId, local_protection::RootKey, password::Password, seed::Seed};
use pigeon_store::database::Database;

use super::*;
use crate::profile::{
    devices::device_id, environment::DraftEnvironment, key_protection::NewKeys,
    key_protection::write_new_key_files, open::staging,
};

/// The tier a run creates at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    /// The store answers: the selection gives T1.
    OsKeychain,
    /// The store does not exist here: the selection gives T2.
    PasswordOnly,
}

impl Tier {
    const ALL: [Self; 2] = [Self::OsKeychain, Self::PasswordOnly];

    fn store(self) -> CountingKeyStore {
        CountingKeyStore::new(match self {
            Self::OsKeychain => Script::present(),
            Self::PasswordOnly => Script::answering(Availability::Absent),
        })
    }

    const fn kind(self) -> u8 {
        match self {
            Self::OsKeychain => T1_KIND,
            Self::PasswordOnly => T2_KIND,
        }
    }
}

/// How the exclusive write of the key file goes wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFileFault {
    /// Another creator's key file is found: nothing is written.
    Taken,
    /// The disk refuses before the key file is written.
    Refuses,
    /// The key file is linked, then the directory sync fails.
    FailsAfterTheLink,
}

/// How the promotion of the staging database goes wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromotionFault {
    /// Fails before anything is renamed.
    BeforeTheRename,
    /// Renames, then the sync of the directory fails.
    AfterTheRename,
}

/// The real file system with the faults a test asks for, each failing once.
struct Faulty {
    key_file: Option<KeyFileFault>,
    promotion: Option<PromotionFault>,
    /// Every removal of the staging database fails.
    staging_stays: bool,
    /// After the record of the attempt the attempt list reads as absent, so the
    /// T1 key-file write is refused before it writes.
    list_lost: bool,
    recorded: AtomicBool,
    failed: AtomicBool,
}

impl Faulty {
    const fn new(key_file: Option<KeyFileFault>, promotion: Option<PromotionFault>) -> Self {
        Self {
            key_file,
            promotion,
            staging_stays: false,
            list_lost: false,
            recorded: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        }
    }

    const fn fault_free() -> Self {
        Self::new(None, None)
    }

    const fn key_file(fault: KeyFileFault) -> Self {
        Self::new(Some(fault), None)
    }

    const fn promotion(fault: PromotionFault) -> Self {
        Self::new(None, Some(fault))
    }

    /// Whether the fault of this call is to be raised: once.
    fn raises(&self) -> bool {
        !self.failed.swap(true, Ordering::SeqCst)
    }
}

impl FileSystem for Faulty {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let is_list = path.to_string_lossy().ends_with(ATTEMPT_LIST);
        if is_list && self.list_lost && self.recorded.load(Ordering::SeqCst) {
            return Err(ReadError::NotFound);
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if !is_sibling(&target, SiblingFile::KeyFile) {
            return PlatformFiles.create_new_atomically(target, bytes);
        }
        match self.key_file {
            Some(KeyFileFault::Taken) => Err(io::ErrorKind::AlreadyExists.into()),
            Some(KeyFileFault::Refuses) => Err(io::Error::other("disk full")),
            Some(KeyFileFault::FailsAfterTheLink) => {
                PlatformFiles.create_new_atomically(target, bytes)?;
                Err(io::Error::other("the directory could not be synced"))
            }
            None => PlatformFiles.create_new_atomically(target, bytes),
        }
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if self.staging_stays && is_sibling(&target, SiblingFile::Staging) {
            return Err(io::Error::other("the staging database is busy"));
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
        match self.promotion {
            Some(PromotionFault::BeforeTheRename) if self.raises() => {
                Err(io::Error::other("the rename failed"))
            }
            Some(PromotionFault::AfterTheRename) if self.raises() => {
                PlatformFiles.promote_staging(promotion)?;
                Err(io::Error::other("the directory could not be synced"))
            }
            Some(_) | None => PlatformFiles.promote_staging(promotion),
        }
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        let recorded = PlatformFiles.record_attempt(target, prepared);
        self.recorded.store(true, Ordering::SeqCst);
        recorded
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

/// What a run of the staged creation starts from.
#[derive(Clone, Copy, Default)]
struct Start {
    /// A staging file of a creation that crashed is in the way (the caller of the
    /// staged creation removes it first; here nobody did).
    staging_in_the_way: bool,
    /// The records cannot be written into the staging database.
    records_fail: bool,
    /// The password-only choice of the caller.
    password_only_choice: bool,
}

/// One run of `write_new_key_files` on a fresh directory.
struct Run {
    directory: tempfile::TempDir,
    store: CountingKeyStore,
    result: Result<NewKeys, ProfileError>,
}

impl Run {
    fn path(&self) -> PathBuf {
        database_path(&self.directory)
    }

    fn names(&self) -> Vec<String> {
        file_names(self.directory.path())
    }

    fn has(&self, suffix: &str) -> bool {
        self.names()
            .iter()
            .any(|name| name.ends_with(suffix) && name.starts_with("profile.db"))
    }
}

fn run(tier: Tier, files: &dyn FileSystem, start: Start) -> Run {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = tier.store();
    if start.staging_in_the_way {
        crate::test_files::write(sibling(&path, ".creating"), b"left by a crash").unwrap();
    }
    let seed: Seed = crate::test_seed::from_provisioning(SEED).unwrap();
    let password = Password::for_set(PASSWORD).unwrap();
    let records = |database: &Database, root_key: &RootKey| {
        if start.records_fail {
            return Err(StoreError::from(io::Error::other(
                "the records cannot be written",
            )));
        }
        staging::write_records(
            database,
            (DeviceId::new(1).unwrap(), false),
            (root_key, &seed),
        )
    };
    let result = with_key_store(&store, || {
        // Made under the store: the environment holds the store of its thread.
        let environment = if start.password_only_choice {
            Environment::for_open()
                .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer)
        } else {
            Environment::for_open()
        };
        let key_files = KeyFiles::with_kdf_cost(&path, files, kdf_cost_of_this_build()).unwrap();
        let mut lock = ProfileLock::acquire(&path).unwrap();
        write_new_key_files(
            &key_files,
            &mut lock,
            (&password, &seed),
            &records,
            &environment,
        )
    });
    Run {
        directory,
        store,
        result,
    }
}

/// No database, no key file and no staging file of the creation are at the path.
fn assert_nothing_of_the_creation_is_left(run: &Run, tier: Tier) {
    assert!(!run.path().exists(), "{tier:?}: a database is there");
    assert!(!run.has(".rootkey"), "{tier:?}: a key file is there");
    assert!(!run.has(".creating"), "{tier:?}: a staging file is there");
    assert!(
        !run.has(".creating-journal"),
        "{tier:?}: a staging journal is there"
    );
}

fn is_io(result: &Result<NewKeys, ProfileError>) -> bool {
    matches!(result, Err(ProfileError::Store(StoreError::Io(_))))
}

#[test]
fn a_creation_that_succeeds_promotes_the_staging_database_beside_its_key_file() {
    for tier in Tier::ALL {
        let run = run(tier, &Faulty::fault_free(), Start::default());

        let keys = run.result.as_ref().unwrap_or_else(|error| {
            panic!("{tier:?}: {error:?}");
        });
        assert!(!run.has(".creating"), "{tier:?}: the staging file is gone");
        assert_eq!(kind_on_disk(&run.path()), tier.kind());
        let database = Database::open(&run.path(), &keys.database_key).unwrap();
        assert_eq!(
            &*database.get(device_id::RECORD_NAME).unwrap().unwrap(),
            &[1],
            "{tier:?}: the records are in the promoted database"
        );
    }
}

#[test]
fn a_staging_database_that_cannot_be_created_removes_what_is_in_its_way_and_writes_no_key_file() {
    for tier in Tier::ALL {
        let start = Start {
            staging_in_the_way: true,
            ..Start::default()
        };

        let run = run(tier, &Faulty::fault_free(), start);

        assert!(
            matches!(
                run.result,
                Err(ProfileError::Store(StoreError::DatabaseFile))
            ),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn records_that_cannot_be_written_remove_the_staging_database_and_write_no_key_file() {
    for tier in Tier::ALL {
        let start = Start {
            records_fail: true,
            ..Start::default()
        };

        let run = run(tier, &Faulty::fault_free(), start);

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn another_creators_key_file_is_the_error_and_only_the_staging_database_goes() {
    for tier in Tier::ALL {
        let run = run(
            tier,
            &Faulty::key_file(KeyFileFault::Taken),
            Start::default(),
        );

        assert!(
            matches!(run.result, Err(ProfileError::AlreadyExists)),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn a_key_file_write_that_fails_before_it_writes_removes_the_staging_database() {
    for tier in Tier::ALL {
        let run = run(
            tier,
            &Faulty::key_file(KeyFileFault::Refuses),
            Start::default(),
        );

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn a_key_file_linked_and_then_failed_is_cleared_with_the_staging_database() {
    for tier in Tier::ALL {
        let faulty = Faulty::key_file(KeyFileFault::FailsAfterTheLink);

        let run = run(tier, &faulty, Start::default());

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn a_promotion_that_fails_before_the_rename_clears_the_key_file_and_the_staging_database() {
    for tier in Tier::ALL {
        let faulty = Faulty::promotion(PromotionFault::BeforeTheRename);

        let run = run(tier, &faulty, Start::default());

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn a_promotion_whose_sync_fails_after_the_rename_keeps_the_database_and_the_key_file_that_opens_it()
{
    for tier in Tier::ALL {
        let faulty = Faulty::promotion(PromotionFault::AfterTheRename);

        let run = run(tier, &faulty, Start::default());

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert!(run.path().is_file(), "{tier:?}: the database stays");
        assert!(run.has(".rootkey"), "{tier:?}: the key file stays");
        assert!(!run.has(".creating"), "{tier:?}: no staging file stays");
        let reopened = with_key_store(&run.store, || {
            Profile::open_existing_in(
                &run.path(),
                PASSWORD.as_bytes(),
                &DraftEnvironment::for_open(),
            )
        });
        assert!(reopened.is_ok(), "{tier:?}: {:?}", reopened.err());
    }
}

#[test]
fn a_staging_database_that_cannot_be_removed_stays_for_the_next_creation_and_is_not_hidden() {
    for tier in Tier::ALL {
        let mut faulty = Faulty::promotion(PromotionFault::BeforeTheRename);
        faulty.staging_stays = true;

        let run = run(tier, &faulty, Start::default());

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert!(run.has(".creating"), "{tier:?}: the staging file stays");
        assert!(
            !run.has(".rootkey"),
            "{tier:?}: the clearing took the key file"
        );
        assert!(!run.path().exists(), "{tier:?}: no database");
        let next = with_key_store(&run.store, || {
            Profile::open_or_create(&run.path(), PASSWORD.as_bytes(), SEED)
        });
        assert!(next.is_ok(), "{tier:?}: {:?}", next.err());
    }
}

/// A T1 key file refused before it writes, with the choice, falls to T2: the staging
/// database of the T1 keys went first, so the T2 creation builds its own.
#[test]
fn a_refused_t1_key_file_write_removes_its_staging_database_before_the_choice_gives_t2() {
    let mut faulty = Faulty::fault_free();
    faulty.list_lost = true;
    let start = Start {
        password_only_choice: true,
        ..Start::default()
    };

    let run = run(Tier::OsKeychain, &faulty, start);

    assert!(run.result.is_ok(), "{:?}", run.result.as_ref().err());
    assert_eq!(kind_on_disk(&run.path()), T2_KIND);
    assert!(run.path().is_file());
    assert!(!run.has(".creating"));
}

/// The same refusal without the choice is the refusal of the attempt list, and the
/// staging database is gone with nothing else of the creation.
#[test]
fn a_refused_t1_key_file_write_without_the_choice_is_the_refusal_and_removes_the_staging_database()
{
    let mut faulty = Faulty::fault_free();
    faulty.list_lost = true;

    let run = run(Tier::OsKeychain, &faulty, Start::default());

    assert!(
        matches!(
            run.result,
            Err(ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptNotListed))
        ),
        "{:?}",
        run.result.as_ref().err()
    );
    assert_nothing_of_the_creation_is_left(&run, Tier::OsKeychain);
}

/// A refusal whose staging database cannot be removed is no fallback: the error
/// is the one of the removal, and no T2 creation is tried over the file that stays.
#[test]
fn a_refused_t1_key_file_write_whose_staging_database_stays_gives_no_t2_under_the_choice() {
    let mut faulty = Faulty::fault_free();
    faulty.list_lost = true;
    faulty.staging_stays = true;
    let start = Start {
        password_only_choice: true,
        ..Start::default()
    };

    let run = run(Tier::OsKeychain, &faulty, start);

    assert!(is_io(&run.result), "{:?}", run.result.as_ref().err());
    assert!(run.has(".creating"), "the staging file stays");
    assert!(!run.path().exists());
    assert!(!run.has(".rootkey"), "no T2 key file");
}
