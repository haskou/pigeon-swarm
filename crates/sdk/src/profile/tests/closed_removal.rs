// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::remove_in`: a closed profile goes whole and alone, a stopped
//! removal is taken up again, and everything that is no closed profile is
//! refused with every file as it was.
//!
//! Real profiles and real files in a temporary directory; the credential store
//! is the in-memory one, never the one of the system.

use std::{cell::Cell, fs};

use pigeon_platform::{
    key_files::ReadError,
    keystore::{Availability, FactorSourceError, Removal, TemporaryReason},
};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, PlatformFiles, ProfileRemoved},
};

use super::*;
use crate::{
    error::StoreCause,
    profile::{
        closed_removal::remove_closed,
        environment::{Environment, ProfileEnvironment},
        test_environment::{CountingKeyStore, Script, with_key_store},
    },
    test_files::{link_directory, sibling},
};

mod key_file_alone;

fn present_store() -> CountingKeyStore {
    CountingKeyStore::new(Script::present())
}

/// Every entry of `directory`, the lock files too, with its bytes; a link by
/// what it names.
fn everything_in(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let path = entry.path();
            let bytes = match fs::read_link(&path) {
                Ok(target) => target.to_string_lossy().into_owned().into_bytes(),
                Err(_) => fs::read(&path).unwrap(),
            };
            (entry.file_name().to_string_lossy().into_owned(), bytes)
        })
        .collect();
    entries.sort();
    entries
}

fn names_in(directory: &Path) -> Vec<String> {
    everything_in(directory)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

/// A closed profile at `<directory>/<name>`, its device key in `store`.
fn closed_profile(store: &CountingKeyStore, directory: &Path, name: &str) -> PathBuf {
    let path = directory.join(name);
    drop(open(store, &path));
    path
}

fn open(store: &CountingKeyStore, path: &Path) -> Profile {
    with_key_store(store, || {
        Profile::open_or_create(path, PASSWORD.as_bytes(), SEED).unwrap()
    })
}

fn remove(store: &CountingKeyStore, path: &Path) -> Result<ProfileRemoved, ProfileError> {
    with_key_store(store, || {
        Profile::remove_in(path, &ProfileEnvironment::for_open())
    })
}

fn is_key_file_refusal<T>(result: &Result<T, ProfileError>, wanted: KeyFileError) -> bool {
    matches!(result, Err(ProfileError::Store(StoreCause(StoreError::KeyFile(error)))) if *error == wanted)
}

/// The real file system until the removal of the file of `role`, which fails:
/// before the file goes, or after it went.
struct StopsAt {
    role: TargetRole,
    after: bool,
    stopped: Cell<bool>,
}

impl StopsAt {
    fn file(role: TargetRole, after: bool) -> Forwarding<Self> {
        Forwarding(Self {
            role,
            after,
            stopped: Cell::new(false),
        })
    }
}

impl FileOverrides for StopsAt {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        // A stopped process removes nothing more.
        if self.stopped.get() {
            return Err(io::Error::other("stopped by the test"));
        }
        if target.role() == self.role {
            self.stopped.set(true);
            if self.after {
                PlatformFiles.remove(target)?;
            }
            return Err(io::Error::other("stopped by the test"));
        }
        PlatformFiles.remove(target)
    }
}

fn remove_until(
    store: &CountingKeyStore,
    path: &Path,
    files: &dyn FileSystem,
) -> Result<ProfileRemoved, ProfileError> {
    with_key_store(store, || {
        remove_closed(path, &Environment::for_open(), files)
    })
}

#[test]
fn a_closed_profile_goes_whole_and_the_one_beside_it_stays_byte_for_byte() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let kept = closed_profile(&store, directory.path(), "kept.db");
    let kept_items = store.item_names();
    let before = everything_in(directory.path());
    let gone = closed_profile(&store, directory.path(), "gone.db");
    for suffix in ["-wal", "-shm", "-journal", ".locator-01"] {
        files::write(sibling(&gone, suffix), b"left by a crash").unwrap();
    }
    assert_eq!(store.item_names().len(), 2, "each profile has its own item");

    let removed = remove(&store, &gone);

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    let mut after = everything_in(directory.path());
    after.retain(|(name, _)| name != "gone.db.lock");
    assert_eq!(after, before);
    assert_eq!(store.item_names(), kept_items);
    drop(open(&store, &kept));
}

#[test]
fn an_open_profile_is_refused_and_nothing_changes() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = directory.path().join("profile.db");
    let profile = open(&store, &path);
    let before = everything_in(directory.path());
    let calls = store.calls();

    let result = remove(&store, &path);

    assert!(
        matches!(result, Err(ProfileError::AlreadyOpen)),
        "{result:?}"
    );
    assert_eq!(everything_in(directory.path()), before);
    assert_eq!(store.calls(), calls, "the key store is asked nothing");
    drop(profile);
}

#[test]
fn a_profile_that_no_longer_opens_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let lost_item = closed_profile(&store, directory.path(), "lost.db");
    let damaged = closed_profile(&store, directory.path(), "damaged.db");
    files::write(sibling(&damaged, ".rootkey"), b"x").unwrap();
    let empty_store = present_store();

    let lost = remove(&empty_store, &lost_item);
    let broken = remove(&store, &damaged);

    assert!(lost.is_ok(), "{lost:?}");
    assert!(matches!(broken, Ok(ProfileRemoved::Complete)), "{broken:?}");
    assert!(!lost_item.exists() && !damaged.exists());
    assert!(!sibling(&lost_item, ".rootkey").exists());
    assert!(!sibling(&damaged, ".rootkey").exists());
}

#[test]
fn a_removal_stopped_at_any_file_is_finished_by_the_next_call() {
    let roles = [
        TargetRole::Database,
        TargetRole::Sibling(SiblingFile::Wal),
        TargetRole::Sibling(SiblingFile::KeyFile),
        TargetRole::Sibling(SiblingFile::Locator(0x01)),
        TargetRole::Sibling(SiblingFile::Locator(0x10)),
    ];
    for role in roles {
        for after in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let store = present_store();
            let path = closed_profile(&store, directory.path(), "profile.db");

            let stopped = remove_until(&store, &path, &StopsAt::file(role, after));
            assert!(
                !matches!(stopped, Ok(ProfileRemoved::Complete)),
                "{role:?} {after}: {stopped:?}"
            );

            let again = remove(&store, &path);

            // A stop that left no file and no item has nothing to finish.
            assert!(
                matches!(again, Ok(ProfileRemoved::Complete))
                    || is_key_file_refusal(&again, KeyFileError::NoProfile),
                "{role:?} {after}: {again:?}"
            );
            assert_eq!(
                names_in(directory.path()),
                ["profile.db.lock"],
                "{role:?} {after}"
            );
            assert_eq!(
                store.item_names(),
                Vec::<Vec<u8>>::new(),
                "{role:?} {after}"
            );
        }
    }
}

/// Takes the key file away once it was read, as another process may between the
/// look before the lock and the one under it.
struct KeyFileGoesAfterTheFirstRead;

impl FileOverrides for KeyFileGoesAfterTheFirstRead {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let read = PlatformFiles.read_bounded(path, max_len);
        if path.to_string_lossy().ends_with(".rootkey") && read.is_ok() {
            files::remove_file(path).unwrap();
        }
        read
    }
}

#[test]
fn what_is_removed_is_decided_under_the_lock_not_by_the_look_before_it() {
    let directory = tempfile::tempdir().unwrap();
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    let path = closed_profile(&store, directory.path(), "profile.db");
    let database = fs::read(&path).unwrap();

    let result = remove_until(&store, &path, &Forwarding(KeyFileGoesAfterTheFirstRead));

    assert!(
        is_key_file_refusal(&result, KeyFileError::NoProfile),
        "{result:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), database);
}

#[test]
fn a_temporary_that_holds_a_wrap_is_removed_alone() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = directory.path().join("profile.db");
    files::write(sibling(&path, ".rootkey.tmp-3"), b"a sealed wrap").unwrap();

    let removed = remove(&store, &path);

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    assert_eq!(names_in(directory.path()), ["profile.db.lock"]);
}

/// The stop between the last database file and the key file leaves a key file
/// alone, which no creation takes for its own leftover.
#[test]
fn a_removal_that_stopped_after_the_database_went_is_finished_by_remove_in() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = closed_profile(&store, directory.path(), "profile.db");
    let key_file = TargetRole::Sibling(SiblingFile::KeyFile);
    let stopped = remove_until(&store, &path, &StopsAt::file(key_file, false));
    assert!(stopped.is_err(), "{stopped:?}");
    assert!(!path.exists() && sibling(&path, ".rootkey").exists());
    let blocked = with_key_store(&store, || {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
    });
    assert!(blocked.is_err(), "the key file blocks a new profile");

    let finished = remove(&store, &path);

    assert!(
        matches!(finished, Ok(ProfileRemoved::Complete)),
        "{finished:?}"
    );
    assert_eq!(names_in(directory.path()), ["profile.db.lock"]);
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    drop(open(&store, &path));
}

#[test]
fn an_item_the_store_kept_is_removed_by_the_next_call() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = closed_profile(&store, directory.path(), "profile.db");
    let mut script = Script::present();
    script.removals = vec![Err(FactorSourceError::Temporary(
        TemporaryReason::StoreLocked,
    ))];
    store.set_script(script);

    let first = remove(&store, &path);
    assert!(matches!(first, Ok(ProfileRemoved::T1ItemKept)), "{first:?}");
    assert_eq!(
        names_in(directory.path()),
        ["profile.db.lock", "profile.db.t1-attempts"]
    );
    let second = remove(&store, &path);

    assert!(matches!(second, Ok(ProfileRemoved::Complete)), "{second:?}");
    assert_eq!(names_in(directory.path()), ["profile.db.lock"]);
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_store_that_cannot_answer_refuses_the_removal_and_no_file_changes() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = closed_profile(&store, directory.path(), "profile.db");
    let before = everything_in(directory.path());
    store.set_script(Script::answering(Availability::Temporary(
        TemporaryReason::StoreLocked,
    )));

    let result = remove(&store, &path);

    assert!(
        is_key_file_refusal(&result, KeyFileError::KeyStoreNotReady),
        "{result:?}"
    );
    assert_eq!(everything_in(directory.path()), before);
}

/// An unlock settles what a failed set-up left on the attempt list; a profile
/// nobody can unlock never gets there, so the removal does it.
#[test]
fn an_entry_of_an_earlier_set_up_does_not_block_the_removal() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let mut script = Script::present();
    script.create = Some(FactorSourceError::Temporary(TemporaryReason::StoreLocked));
    script.removals = vec![Ok(Removal::AbsentPending); 8];
    let store = CountingKeyStore::new(script);
    let failed = with_key_store(&store, || {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
    });
    assert!(failed.is_err());
    // The password-only profile that is then made keeps the list.
    drop(open(
        &CountingKeyStore::new(Script::answering(Availability::Absent)),
        &path,
    ));
    assert!(sibling(&path, ".t1-attempts").exists());

    let removed = remove(&present_store(), &path);

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    assert_eq!(names_in(directory.path()), ["profile.db.lock"]);
}

#[test]
fn a_path_that_is_no_profile_is_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = directory.path().join("profile.db");

    let nothing = remove(&store, &path);
    assert!(
        is_key_file_refusal(&nothing, KeyFileError::NoProfile),
        "{nothing:?}"
    );
    assert_eq!(names_in(directory.path()), Vec::<String>::new());

    files::write(&path, b"a file of the user").unwrap();
    files::write(sibling(&path, ".locator-10"), b"another").unwrap();
    let before = everything_in(directory.path());
    let foreign = remove(&store, &path);

    assert!(
        is_key_file_refusal(&foreign, KeyFileError::NoProfile),
        "{foreign:?}"
    );
    assert_eq!(everything_in(directory.path()), before);
    assert_eq!(store.calls(), Vec::new());
}

#[test]
fn a_creation_that_did_not_finish_is_refused_and_nothing_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = closed_profile(&store, directory.path(), "profile.db");
    files::copy(&path, sibling(&path, ".creating")).unwrap();
    files::remove_file(&path).unwrap();
    let before = everything_in(directory.path());

    let result = remove(&store, &path);

    assert!(
        matches!(result, Err(ProfileError::IncompleteCreation)),
        "{result:?}"
    );
    assert_eq!(everything_in(directory.path()), before);
}

#[test]
fn a_link_is_never_followed() {
    let directory = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let store = present_store();
    let real = closed_profile(&store, elsewhere.path(), "real.db");
    let outside = elsewhere.path().join("outside");
    files::write(&outside, b"a file of the user").unwrap();
    let before = everything_in(elsewhere.path());
    let path = closed_profile(&store, directory.path(), "profile.db");
    let link = directory.path().join("link.db");
    if !link_directory(&real.to_string_lossy(), &link) {
        return;
    }
    for suffix in ["-wal", ".locator-01"] {
        assert!(link_directory(
            &outside.to_string_lossy(),
            &sibling(&path, suffix)
        ));
    }

    let through_a_link = remove(&store, &link);
    let removed = remove(&store, &path);

    assert!(
        is_key_file_refusal(&through_a_link, KeyFileError::InvalidPath),
        "{through_a_link:?}"
    );
    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    assert_eq!(everything_in(elsewhere.path()), before);
    assert_eq!(names_in(directory.path()), ["link.db", "profile.db.lock"]);
}
