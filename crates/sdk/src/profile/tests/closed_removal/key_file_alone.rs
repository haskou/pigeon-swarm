// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::remove_key_file_alone_in`: a key file that is alone goes with what belongs to it,
//! every other state of the folder stays as it is, and a database is never removed, whenever it
//! comes.

use std::cell::RefCell;

use pigeon_platform::profile_lock::LockError;

use super::*;
use crate::profile::closed_removal::remove_closed_key_file_alone;

/// The bytes of a database that somebody puts back at its path by hand.
const PUT_BACK: &[u8] = b"a database that somebody put back";

type Answer = Result<Option<ProfileRemoved>, ProfileError>;

fn remove_alone(store: &CountingKeyStore, path: &Path) -> Answer {
    with_key_store(store, || {
        Profile::remove_key_file_alone_in(path, &ProfileEnvironment::for_open())
    })
}

fn remove_alone_through(store: &CountingKeyStore, path: &Path, files: &dyn FileSystem) -> Answer {
    with_key_store(store, || {
        remove_closed_key_file_alone(path, &Environment::for_open(), files)
    })
}

/// The path of a closed profile whose database is gone, its device key in `store`.
fn key_file_alone(store: &CountingKeyStore, directory: &Path, name: &str) -> PathBuf {
    let path = closed_profile(store, directory, name);
    files::remove_file(&path).unwrap();
    path
}

fn is_complete(answer: &Answer) -> bool {
    matches!(answer, Ok(Some(ProfileRemoved::Complete)))
}

#[test]
fn a_key_file_that_is_alone_goes_and_the_profile_beside_it_stays_byte_for_byte() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let kept = closed_profile(&store, directory.path(), "kept.db");
    let kept_items = store.item_names();
    let before = everything_in(directory.path());
    let gone = key_file_alone(&store, directory.path(), "gone.db");
    for suffix in ["-wal", "-shm", "-journal", ".locator-02"] {
        files::write(sibling(&gone, suffix), b"left by a crash").unwrap();
    }

    let removed = remove_alone(&store, &gone);

    assert!(is_complete(&removed), "{removed:?}");
    let mut after = everything_in(directory.path());
    after.retain(|(name, _)| name != "gone.db.lock");
    assert_eq!(after, before);
    assert_eq!(store.item_names(), kept_items);
    drop(open(&store, &kept));
}

#[test]
fn a_damaged_key_file_that_is_alone_goes_too() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = key_file_alone(&store, directory.path(), "profile.db");
    files::write(sibling(&path, ".rootkey"), b"x").unwrap();

    let removed = remove_alone(&store, &path);

    assert!(is_complete(&removed), "{removed:?}");
    assert_eq!(names_in(directory.path()), ["profile.db.lock"]);
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
}

/// One row for each other state of the folder. The lock file that a closed profile left goes
/// first, so a new one would show.
#[test]
fn every_state_but_a_key_file_that_is_alone_answers_none_and_changes_nothing() {
    type Prepare = fn(&CountingKeyStore, &Path);
    let states: [(&str, Prepare); 10] = [
        ("nothing", |_, _| {}),
        ("a whole profile", |store, path| drop(open(store, path))),
        ("an unusable key file beside a database", |store, path| {
            drop(open(store, path));
            files::write(sibling(path, ".rootkey"), b"x").unwrap();
        }),
        ("a database alone", |_, path| {
            files::write(path, PUT_BACK).unwrap();
        }),
        ("the leftover of a creation", |store, path| {
            drop(open(store, path));
            files::rename(path, sibling(path, ".creating")).unwrap();
        }),
        ("a staging database alone", |_, path| {
            files::write(sibling(path, ".creating"), b"half written").unwrap();
        }),
        ("the locator of a hardware key alone", |_, path| {
            files::write(sibling(path, ".locator-02"), [1, 2, 7]).unwrap();
        }),
        ("the locator of a key-store item alone", |_, path| {
            files::write(sibling(path, ".locator-10"), [1, 0x10, 7]).unwrap();
        }),
        ("an attempt list alone", |_, path| {
            files::write(sibling(path, ".t1-attempts"), b"any bytes").unwrap();
        }),
        ("a temporary of a key file alone", |_, path| {
            files::write(sibling(path, ".rootkey.tmp-3"), b"a sealed wrap").unwrap();
        }),
    ];
    for (state, prepare) in states {
        let directory = tempfile::tempdir().unwrap();
        let store = present_store();
        let path = directory.path().join("profile.db");
        prepare(&store, &path);
        let lock_file = sibling(&path, ".lock");
        if lock_file.exists() {
            files::remove_file(&lock_file).unwrap();
        }
        let before = everything_in(directory.path());
        let calls = store.calls();

        let answer = remove_alone(&store, &path);

        assert!(matches!(answer, Ok(None)), "{state}: {answer:?}");
        assert_eq!(everything_in(directory.path()), before, "{state}");
        assert_eq!(store.calls(), calls, "{state}: the key store is not asked");
    }
}

#[test]
fn a_link_at_the_path_is_refused_and_nothing_changes() {
    let directory = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let store = present_store();
    let real = key_file_alone(&store, elsewhere.path(), "real.db");
    let link = directory.path().join("link.db");
    if !link_directory(&real.to_string_lossy(), &link) {
        return;
    }
    let before = (
        everything_in(directory.path()),
        everything_in(elsewhere.path()),
    );

    let answer = remove_alone(&store, &link);

    assert!(
        is_key_file_refusal(&answer, KeyFileError::InvalidPath),
        "{answer:?}"
    );
    let after = (
        everything_in(directory.path()),
        everything_in(elsewhere.path()),
    );
    assert_eq!(after, before);
}

/// Puts a database at the path once the key file was read for the first time, which is in the look
/// before the lock and after that look asked for the database.
struct DatabaseComesInTheFirstLook {
    database: PathBuf,
    came: Cell<bool>,
}

impl FileOverrides for DatabaseComesInTheFirstLook {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let read = PlatformFiles.read_bounded(path, max_len);
        if path.to_string_lossy().ends_with(".rootkey") && !self.came.replace(true) {
            files::write(&self.database, PUT_BACK).unwrap();
        }
        read
    }
}

#[test]
fn a_database_that_comes_before_the_lock_keeps_its_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = key_file_alone(&store, directory.path(), "profile.db");
    let mut wanted = everything_in(directory.path());
    wanted.insert(0, ("profile.db".to_owned(), PUT_BACK.to_vec()));
    let calls = store.calls();
    let files = Forwarding(DatabaseComesInTheFirstLook {
        database: path.clone(),
        came: Cell::new(false),
    });

    let answer = remove_alone_through(&store, &path, &files);

    assert!(files.0.came.get(), "the database came");
    assert_eq!(everything_in(directory.path()), wanted, "{answer:?}");
    assert!(matches!(answer, Ok(None)), "{answer:?}");
    assert_eq!(store.calls(), calls, "the key store is not asked");
}

/// Puts a database at the path when the first file is about to go.
struct DatabaseComesAtTheFirstRemoval {
    database: PathBuf,
    came: Cell<bool>,
}

impl FileOverrides for DatabaseComesAtTheFirstRemoval {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if !self.came.replace(true) {
            files::write(&self.database, PUT_BACK).unwrap();
        }
        PlatformFiles.remove(target)
    }
}

#[test]
fn a_database_that_comes_after_the_look_is_never_removed() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = key_file_alone(&store, directory.path(), "profile.db");
    let files = Forwarding(DatabaseComesAtTheFirstRemoval {
        database: path.clone(),
        came: Cell::new(false),
    });

    let answer = remove_alone_through(&store, &path, &files);

    assert_eq!(
        names_in(directory.path()),
        ["profile.db", "profile.db.lock"],
        "{answer:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), PUT_BACK);
    assert!(is_complete(&answer), "{answer:?}");
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_call_stopped_at_any_file_is_finished_by_the_next_or_finds_no_key_file() {
    let siblings = [
        SiblingFile::Wal,
        SiblingFile::Shm,
        SiblingFile::Journal,
        SiblingFile::KeyFile,
        SiblingFile::ChipAsked,
        SiblingFile::Locator(0x02),
        SiblingFile::Locator(0x03),
        SiblingFile::Locator(0x04),
        SiblingFile::Locator(0x05),
        SiblingFile::Locator(0x10),
    ];
    for file in siblings {
        for after in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let store = present_store();
            let path = key_file_alone(&store, directory.path(), "profile.db");
            let stops = StopsAt::file(TargetRole::Sibling(file), after);

            let stopped = remove_alone_through(&store, &path, &stops);

            assert!(stops.0.stopped.get(), "{file:?} {after}: no stop");
            assert!(!is_complete(&stopped), "{file:?} {after}: {stopped:?}");
            let key_file_left = sibling(&path, ".rootkey").exists();
            let left = everything_in(directory.path());

            let again = remove_alone(&store, &path);

            if key_file_left {
                assert!(is_complete(&again), "{file:?} {after}: {again:?}");
            } else {
                assert!(matches!(again, Ok(None)), "{file:?} {after}: {again:?}");
                assert_eq!(everything_in(directory.path()), left, "{file:?} {after}");
                // What such a stop leaves is the work of the removal of a closed profile.
                let rest = remove(&store, &path);
                assert!(
                    matches!(rest, Ok(ProfileRemoved::Complete))
                        || is_key_file_refusal(&rest, KeyFileError::NoProfile),
                    "{file:?} {after}: {rest:?}"
                );
            }
            assert_eq!(
                names_in(directory.path()),
                ["profile.db.lock"],
                "{file:?} {after}"
            );
            assert_eq!(
                store.item_names(),
                Vec::<Vec<u8>>::new(),
                "{file:?} {after}"
            );
        }
    }
}

/// The database of an open profile is there, so the look before the lock ends the call.
#[test]
fn an_open_profile_with_its_database_answers_none_and_nothing_changes() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = directory.path().join("profile.db");
    let _profile = open(&store, &path);
    let before = everything_in(directory.path());
    let calls = store.calls();

    let answer = remove_alone(&store, &path);

    assert!(matches!(answer, Ok(None)), "{answer:?}");
    assert_eq!(everything_in(directory.path()), before);
    assert_eq!(store.calls(), calls, "the key store is not asked");
}

#[test]
fn an_open_profile_whose_database_was_moved_away_is_refused_and_nothing_changes() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = directory.path().join("profile.db");
    let _profile = open(&store, &path);
    if files::rename(&path, directory.path().join("moved.db")).is_err() {
        // A platform that moves no open file has no such state.
        return;
    }
    let before = everything_in(directory.path());
    let calls = store.calls();

    let answer = remove_alone(&store, &path);

    assert!(
        matches!(answer, Err(ProfileError::AlreadyOpen)),
        "{answer:?}"
    );
    assert_eq!(everything_in(directory.path()), before);
    assert_eq!(store.calls(), calls, "the key store is not asked");
}

/// Whether the lock was held against another process at each look, which is a read of the key file
/// before the first removal, and at each removal.
struct SecondOpener {
    database: PathBuf,
    held_at_looks: RefCell<Vec<bool>>,
    held_at_removals: RefCell<Vec<bool>>,
}

impl SecondOpener {
    fn is_refused(&self) -> bool {
        matches!(
            ProfileLock::acquire(&self.database),
            Err(LockError::AlreadyHeld)
        )
    }
}

impl FileOverrides for SecondOpener {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let is_key_file = path.to_string_lossy().ends_with(".rootkey");
        if is_key_file && self.held_at_removals.borrow().is_empty() {
            self.held_at_looks.borrow_mut().push(self.is_refused());
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.held_at_removals.borrow_mut().push(self.is_refused());
        PlatformFiles.remove(target)
    }
}

#[test]
fn the_lock_is_held_from_the_look_that_decides_to_the_last_removal() {
    let directory = tempfile::tempdir().unwrap();
    let store = present_store();
    let path = key_file_alone(&store, directory.path(), "profile.db");
    let opener = Forwarding(SecondOpener {
        database: path.clone(),
        held_at_looks: RefCell::default(),
        held_at_removals: RefCell::default(),
    });

    let answer = remove_alone_through(&store, &path, &opener);

    assert!(is_complete(&answer), "{answer:?}");
    assert_eq!(
        opener.0.held_at_looks.into_inner(),
        [false, true, true],
        "the look before the lock, the one under it and the one of the store"
    );
    let at_removals = opener.0.held_at_removals.into_inner();
    assert_eq!(
        at_removals, [true; 10],
        "three side files, the key file, the mark of the chip, five locators"
    );
    drop(ProfileLock::acquire(&path).unwrap());
}
