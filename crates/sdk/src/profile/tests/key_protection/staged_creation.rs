// SPDX-License-Identifier: AGPL-3.0-only
//! What the creation of an identity and of a recovery own of the staged creation of a
//! new profile (`key_protection::staged`), through `Profile::open_in`: the success on
//! each tier, a refused `begin`, the mapping of one failed step to its `ProfileError`, and
//! the fall to T2 under the choice. The failure scenarios of the staged creation itself
//! are tested once, in `key_protection::staged::tests`.

use super::*;
use crate::error::StoreCause;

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

/// Creates a new profile at `path` over `files`, under `store`, with `choice`.
fn create_with_choice_over(
    store: &CountingKeyStore,
    path: &Path,
    files: &dyn FileSystem,
    choice: FirstRunChoice,
) -> Result<Profile, ProfileError> {
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();
    with_key_store(store, || {
        Profile::open_in(
            path,
            PASSWORD.as_bytes(),
            &seed,
            files,
            &Environment::for_open().with_first_run_choice(choice),
        )
    })
}

/// No database, no key file and no staging file of the creation are at `path`.
fn assert_nothing_of_the_creation_is_left(path: &Path, label: &str) {
    assert!(!path.exists(), "{label}: a database is there");
    assert!(
        !sibling(path, KEY_FILE).exists(),
        "{label}: a key file is there"
    );
    assert!(
        !sibling(path, ".creating").exists(),
        "{label}: a staging file is there"
    );
    assert!(
        !sibling(path, ".creating-journal").exists(),
        "{label}: a staging journal is there"
    );
}

#[test]
fn a_creation_that_succeeds_promotes_the_staging_database_beside_its_key_file() {
    for tier in Tier::ALL {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = tier.store();

        let created = create_with_choice_over(
            &store,
            &path,
            &PlatformFiles,
            FirstRunChoice::FollowSelection,
        );

        assert!(created.is_ok(), "{tier:?}: {:?}", created.err());
        drop(created);
        assert!(
            !sibling(&path, ".creating").exists(),
            "{tier:?}: the staging file is gone"
        );
        assert_eq!(kind_on_disk(&path), tier.kind(), "{tier:?}");
        let reopened = open_on(&store, &path);
        assert!(reopened.is_ok(), "{tier:?}: {:?}", reopened.err());
    }
}

#[test]
fn a_refused_begin_writes_no_staging_database_and_no_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = Tier::OsKeychain.store();
    let files = Forwarding(OneWriteFails::new(Failure::RecordIo));

    let refused = create_with_choice_over(&store, &path, &files, FirstRunChoice::FollowSelection);

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreCause(StoreError::Io(
                io::ErrorKind::StorageFull
            ))))
        ),
        "{:?}",
        refused.err()
    );
    assert_nothing_of_the_creation_is_left(&path, "T1");
}

#[test]
fn another_creators_key_file_is_the_error_and_only_the_staging_database_goes() {
    for tier in Tier::ALL {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let store = tier.store();
        let files = Forwarding(OneWriteFails::new(Failure::KeyFileTaken));

        let refused =
            create_with_choice_over(&store, &path, &files, FirstRunChoice::FollowSelection);

        assert!(
            matches!(refused, Err(ProfileError::AlreadyExists)),
            "{tier:?}: {:?}",
            refused.err()
        );
        assert_nothing_of_the_creation_is_left(&path, &format!("{tier:?}"));
    }
}

/// A T1 key file refused before it writes, with the choice, falls to T2: the staging
/// database of the T1 keys went first, so the T2 creation builds its own.
#[test]
fn a_refused_t1_key_file_write_removes_its_staging_database_before_the_choice_gives_t2() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = Tier::OsKeychain.store();
    let files = Forwarding(OneWriteFails::new(Failure::ListLostAfterTheRecord));

    let created = create_with_choice_over(
        &store,
        &path,
        &files,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(created.is_ok(), "{:?}", created.err());
    assert_eq!(kind_on_disk(&path), T2_KIND);
    assert!(path.is_file());
    assert!(!sibling(&path, ".creating").exists());
}

/// The same refusal without the choice is the refusal of the attempt list, and the
/// staging database is gone with nothing else of the creation.
#[test]
fn a_refused_t1_key_file_write_without_the_choice_is_the_refusal_and_removes_the_staging_database()
{
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = Tier::OsKeychain.store();
    let files = Forwarding(OneWriteFails::new(Failure::ListLostAfterTheRecord));

    let refused = create_with_choice_over(&store, &path, &files, FirstRunChoice::FollowSelection);

    assert!(
        matches!(
            refused,
            Err(ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptNotListed))
        ),
        "{:?}",
        refused.err()
    );
    assert_nothing_of_the_creation_is_left(&path, "T1");
}

/// A refusal whose staging database cannot be removed is no fallback: the error
/// is the one of the removal, and no T2 creation is tried over the file that stays.
#[test]
fn a_refused_t1_key_file_write_whose_staging_database_stays_gives_no_t2_under_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = Tier::OsKeychain.store();
    let files = Forwarding(OneWriteFails::new(Failure::ListLostAndStagingStays));

    let refused = create_with_choice_over(
        &store,
        &path,
        &files,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreCause(StoreError::Io(_))))
        ),
        "{:?}",
        refused.err()
    );
    assert!(
        sibling(&path, ".creating").exists(),
        "the staging file stays"
    );
    assert!(!path.exists());
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
}
