// SPDX-License-Identifier: AGPL-3.0-only
//! The staged creation, the one rule that writes the files of a new profile and undoes
//! a failed step: the classification of a failed key-file write, and the failure
//! scenarios of the creation on each tier, once. The creation of a profile enters it
//! through `write_new_key_files`; the callers keep their own tests for what they own.
//!
//! Real files, real keys and the real `SQLCipher` database; a file-system double
//! fails exactly one step.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_crypto::{mothers, password::Password, seed::Seed};
use pigeon_platform::{
    key_files::{KeyFileTarget, SiblingFile, StagingPromotion, TargetRole},
    keystore::Availability,
};
use pigeon_store::key_files::{FileSystem, PlatformFiles};

use super::*;
use crate::{
    error::KeyProtectionError,
    held_lock::HeldLock,
    open::{Creation, OpenIntent, Opened, unlock_or_create},
    set_up::write_new_key_files,
    test_support::{
        CountingKeyStore, Script, TestPorts,
        file_system::{FileOverrides, Forwarding},
    },
};

/// The password of the profiles of these tests.
const PASSWORD: &str = "a good password for a profile";

/// The record the staging database holds from its first moment, besides the
/// seed binding.
const DEVICE_ID_RECORD: &str = "device_id";

#[test]
fn a_refusal_of_the_attempt_list_or_of_a_locator_is_refused_before_the_first_write() {
    for error in [
        KeyFileError::AttemptListFull,
        KeyFileError::AttemptListMalformed,
        KeyFileError::AttemptAlreadyListed,
        KeyFileError::AttemptNotListed,
        KeyFileError::LocatorUnusable,
        KeyFileError::LockOfAnotherDatabase,
        KeyFileError::KindMismatch,
    ] {
        assert_eq!(
            step_of_the_key_file_write(&StoreError::KeyFile(error)),
            FailedAt::KeyFileRefused,
            "{error:?}"
        );
    }
}

#[test]
fn another_creators_key_file_is_a_lost_race() {
    assert_eq!(
        step_of_the_key_file_write(&StoreError::KeyFile(KeyFileError::AlreadyExists)),
        FailedAt::KeyFileLost
    );
}

#[test]
fn a_failure_of_the_disk_is_a_key_file_that_may_be_there() {
    assert_eq!(
        step_of_the_key_file_write(&StoreError::from(io::Error::other("disk full"))),
        FailedAt::KeyFileBegun
    );
    assert_eq!(
        step_of_the_key_file_write(&StoreError::StorageMissingOrPresent),
        FailedAt::KeyFileBegun
    );
}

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
}

/// How the exclusive write of the key file goes wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFileFault {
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

/// The faults a test asks for.
#[derive(Default)]
struct Faults {
    key_file: Option<KeyFileFault>,
    promotion: Option<PromotionFault>,
    /// Every removal of the staging database fails.
    staging_stays: bool,
}

/// The real file system with [`Faults`]; the promotion fails once.
struct Faulty {
    faults: Faults,
    failed: AtomicBool,
}

impl Faulty {
    fn with(faults: Faults) -> Forwarding<Self> {
        Forwarding(Self {
            faults,
            failed: AtomicBool::new(false),
        })
    }

    /// Whether the fault of this call is to be raised: once.
    fn raises(&self) -> bool {
        !self.failed.swap(true, Ordering::SeqCst)
    }
}

impl FileOverrides for Faulty {
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() != TargetRole::Sibling(SiblingFile::KeyFile) {
            return PlatformFiles.create_new_atomically(target, bytes);
        }
        match self.faults.key_file {
            Some(KeyFileFault::Refuses) => Err(io::Error::other("disk full")),
            Some(KeyFileFault::FailsAfterTheLink) => {
                PlatformFiles.create_new_atomically(target, bytes)?;
                Err(io::Error::other("the directory could not be synced"))
            }
            None => PlatformFiles.create_new_atomically(target, bytes),
        }
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if self.faults.staging_stays && target.role() == TargetRole::Sibling(SiblingFile::Staging) {
            return Err(io::Error::other("the staging database is busy"));
        }
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        match self.faults.promotion {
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
}

/// What a run of the staged creation starts from.
#[derive(Clone, Copy, Default)]
struct Start {
    /// A staging file of a creation that crashed is in the way (the caller of the
    /// staged creation removes it first; here nobody did).
    staging_in_the_way: bool,
    /// The records cannot be written into the staging database.
    records_fail: bool,
}

/// One run of `write_new_key_files` on a fresh directory.
struct Run {
    directory: tempfile::TempDir,
    store: CountingKeyStore,
    result: Result<NewKeys, KeyProtectionError>,
}

impl Run {
    fn path(&self) -> PathBuf {
        self.directory.path().join("profile.db")
    }

    /// Whether the file `<database><suffix>` is at the path.
    fn has(&self, suffix: &str) -> bool {
        let mut name = self.path().into_os_string();
        name.push(suffix);
        Path::new(&name).exists()
    }
}

fn run(tier: Tier, files: &dyn FileSystem, start: Start) -> Run {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = tier.store();
    if start.staging_in_the_way {
        pigeon_test_support::files::write(
            format!("{}.creating", path.display()),
            b"left by a crash",
        )
        .unwrap();
    }
    let seed: Seed = mothers::seed_a().unwrap();
    let password = Password::for_set(PASSWORD).unwrap();
    let records = |database: &Database, key: &RootKeyHandle| {
        if start.records_fail {
            return Err(StoreError::from(io::Error::other(
                "the records cannot be written",
            )));
        }
        database.put(DEVICE_ID_RECORD, &[1])?;
        key.bind_with_seed(database, &seed)
    };
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let key_files = KeyFiles::with_kdf_cost(&path, files, ports.ports().kdf_cost).unwrap();
    let mut lock = ProfileLock::acquire(&path).unwrap();
    let result = write_new_key_files(
        &key_files,
        &mut lock,
        &password,
        &seed,
        &records,
        &ports.ports(),
    );
    drop(lock);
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

fn is_io(result: &Result<NewKeys, KeyProtectionError>) -> bool {
    matches!(result, Err(KeyProtectionError::Store(StoreError::Io(_))))
}

#[test]
fn a_staging_database_that_cannot_be_created_removes_what_is_in_its_way_and_writes_no_key_file() {
    for tier in Tier::ALL {
        let start = Start {
            staging_in_the_way: true,
            ..Start::default()
        };

        let run = run(tier, &Faulty::with(Faults::default()), start);

        assert!(
            matches!(
                run.result,
                Err(KeyProtectionError::Store(
                    StoreError::StorageMissingOrPresent
                ))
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

        let run = run(tier, &Faulty::with(Faults::default()), start);

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert_nothing_of_the_creation_is_left(&run, tier);
    }
}

#[test]
fn a_key_file_write_that_fails_before_it_writes_removes_the_staging_database() {
    for tier in Tier::ALL {
        let faulty = Faulty::with(Faults {
            key_file: Some(KeyFileFault::Refuses),
            ..Faults::default()
        });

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
fn a_key_file_linked_and_then_failed_is_cleared_with_the_staging_database() {
    for tier in Tier::ALL {
        let faulty = Faulty::with(Faults {
            key_file: Some(KeyFileFault::FailsAfterTheLink),
            ..Faults::default()
        });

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
        let faulty = Faulty::with(Faults {
            promotion: Some(PromotionFault::BeforeTheRename),
            ..Faults::default()
        });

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
        let faulty = Faulty::with(Faults {
            promotion: Some(PromotionFault::AfterTheRename),
            ..Faults::default()
        });

        let run = run(tier, &faulty, Start::default());

        assert!(
            is_io(&run.result),
            "{tier:?}: {:?}",
            run.result.as_ref().err()
        );
        assert!(run.path().is_file(), "{tier:?}: the database stays");
        assert!(run.has(".rootkey"), "{tier:?}: the key file stays");
        assert!(!run.has(".creating"), "{tier:?}: no staging file stays");
        let reopened = reopen(&run, OpenIntent::OpenExisting, None);
        assert!(reopened.is_ok(), "{tier:?}: {:?}", reopened.err());
    }
}

#[test]
fn a_staging_database_that_cannot_be_removed_stays_for_the_next_creation_and_is_not_hidden() {
    for tier in Tier::ALL {
        let faulty = Faulty::with(Faults {
            promotion: Some(PromotionFault::BeforeTheRename),
            staging_stays: true,
            ..Faults::default()
        });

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
        let seed = mothers::seed_a().unwrap();
        let records =
            |database: &Database, key: &RootKeyHandle| key.bind_with_seed(database, &seed);
        let creation = Creation {
            seed: &seed,
            records: &records,
        };
        let next = reopen(&run, OpenIntent::OpenOrCreate, Some(&creation));
        assert!(next.is_ok(), "{tier:?}: {:?}", next.err());
    }
}

/// An open of the profile of `run` over the store of the run.
fn reopen(
    run: &Run,
    intent: OpenIntent,
    creation: Option<&Creation<'_>>,
) -> Result<Opened, KeyProtectionError> {
    let path = run.path();
    let ports = TestPorts::with_store(Box::new(run.store.clone()));
    let files = KeyFiles::with_kdf_cost(&path, &PlatformFiles, ports.ports().kdf_cost)?;
    let mut lock = HeldLock::take(&path)?;
    unlock_or_create(
        &files,
        &mut lock,
        &path,
        PASSWORD,
        intent,
        creation,
        &ports.ports(),
    )
}
