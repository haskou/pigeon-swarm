// SPDX-License-Identifier: AGPL-3.0-only
//! The profile lock of an activation: the key file is written and the leftovers of an earlier
//! activation are removed only under the lock of the database, so an
//! activation never removes the key file of another creator; and the lock is
//! handed to the opened profile, so no other handle takes it between the write
//! and the open.
//!
//! The race runs against a creator in a second process: this test binary
//! started again, which holds the lock of the same database the way any
//! other process does (the lock is a `flock` on `<db>.lock`, per open file
//! description, `pigeon_platform::profile_lock`). Real profiles, real
//! Argon2id, real `SQLCipher` databases, real key files.

use crate::test_files;
use std::{
    cell::{Cell, RefCell},
    fs,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{ChildStdout, Command, Stdio},
};

use pigeon_platform::{
    key_files::{KeyFileTarget, SiblingFile, TargetRole},
    profile_lock::{LockError, ProfileLock},
};
use pigeon_store::key_files::{FileSystem, PlatformFiles};

use super::{
    activation::{
        Failing, Promotion, activate, activate_through, activate_with, database_path,
        key_file_path, names, real_stat, still_holds_everything,
    },
    drafted, seed,
};
use crate::{
    new_device_draft::{ActivationError, activate::Ports},
    profile::{Profile, environment::Environment},
    test_file_system::{FileOverrides, Forwarding},
};

/// The variable that makes [`creator_in_a_child_process`] run, naming the
/// database it creates. Unset in every ordinary run of the test binary.
const CREATOR_DATABASE: &str = "PIGEON_ACTIVATION_LOCK_CREATOR_DATABASE";

/// The full name of [`creator_in_a_child_process`] for `--exact`.
const CREATOR_TEST: &str = "new_device_draft::tests::activation_lock::creator_in_a_child_process";

/// What the creator prints once its key file is written and its database is
/// not yet there; it then waits for a line on its standard input.
const KEY_FILE_WRITTEN: &str = "ACTIVATION-LOCK-CREATOR=key-file-written";

/// What the creator prints last, followed by `true` when its profile opened.
const CREATOR_OPENED: &str = "ACTIVATION-LOCK-CREATOR-OPENED=";

const CREATOR_PASSWORD: &str = "the password of the other creator";

/// The real file system that stops a creation right after its key file is
/// written, before its database exists: it says so on standard output and
/// waits for a line (or the end) of standard input.
struct StopsAfterTheKeyFile;

impl FileOverrides for StopsAfterTheKeyFile {
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        let is_the_key_file = target.role() == TargetRole::Sibling(SiblingFile::KeyFile);
        let created = PlatformFiles.create_new_atomically(target, bytes);
        if is_the_key_file && created.is_ok() {
            println!("{KEY_FILE_WRITTEN}");
            io::stdout().flush()?;
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line)?;
        }
        created
    }
}

/// Runs only in the child process that the race test starts: creates a profile
/// at the database it is given, stopping after the key file (see
/// [`StopsAfterTheKeyFile`]). It takes no KDF slot: the test that starts it
/// holds none while it derives, so the pair stays within one slot.
#[test]
fn creator_in_a_child_process() {
    let Some(database) = std::env::var_os(CREATOR_DATABASE) else {
        return;
    };
    let opened = Profile::open_in(
        Path::new(&database),
        CREATOR_PASSWORD.as_bytes(),
        &seed(),
        &Forwarding(StopsAfterTheKeyFile),
        &Environment::without_raise(),
    );
    println!("{CREATOR_OPENED}{}", opened.is_ok());
}

/// Reads the lines of the creator until one holds `marker` and returns what
/// follows it on that line; panics with every line read when the creator ends
/// first. The marker is not at the start of its line: the test harness of the
/// child prints `test <name> ... ` with no line end before the test runs.
fn read_until(output: &mut BufReader<ChildStdout>, marker: &str) -> String {
    let mut seen = Vec::new();
    loop {
        let mut line = String::new();
        let read = output.read_line(&mut line).unwrap();
        assert_ne!(read, 0, "the creator ended before {marker}: {seen:?}");
        if let Some((_, rest)) = line.trim_end().split_once(marker) {
            return rest.to_owned();
        }
        seen.push(line);
    }
}

/// The exploit: a creator in another process has written its key
/// file and not yet its database; an activation at the same path sees no
/// database. It must neither remove nor replace the creator's key file, and
/// it changes nothing (the draft stays whole); the creator then finishes.
#[test]
fn an_activation_beside_a_creator_in_another_process_keeps_the_creator_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let mut creator = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CREATOR_TEST, "--nocapture", "--test-threads=1"])
        .env(CREATOR_DATABASE, &database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(creator.stdout.take().unwrap());
    read_until(&mut output, KEY_FILE_WRITTEN);
    let creator_key_file = fs::read(key_file_path(&database)).unwrap();
    assert!(!database.exists(), "the creator has no database yet");

    let activation = activate(&drafted, &database);

    let key_file_after = fs::read(key_file_path(&database));
    creator.stdin.take().unwrap().write_all(b"go on\n").unwrap();
    let creator_opened = read_until(&mut output, CREATOR_OPENED);
    assert!(creator.wait().unwrap().success());
    assert!(
        matches!(activation, Err(ActivationError::AlreadyExists)),
        "{activation:?}",
        activation = activation.as_ref().err()
    );
    assert_eq!(key_file_after.unwrap(), creator_key_file);
    assert!(still_holds_everything(&drafted));
    assert_eq!(creator_opened, "true");
    assert_eq!(names(&directory), ["profile.db", "profile.db.rootkey"]);
}

/// `<db>.lock.moved`, where [`only_the_held_lock_stays_usable`] moves the lock
/// sidecar.
fn moved_lock_sidecar(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".lock.moved");
    name.into()
}

fn lock_sidecar(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".lock");
    name.into()
}

/// Moves the lock sidecar away and puts a directory at its name: the handle
/// that holds the lock keeps its open file, and from here on no acquire at this
/// path can succeed, so a drop followed at once by a new acquire, which no
/// probe in one thread can catch between the two, fails the activation.
fn only_the_held_lock_stays_usable(database: &Path) {
    test_files::rename(lock_sidecar(database), moved_lock_sidecar(database)).unwrap();
    test_files::create_dir(lock_sidecar(database)).unwrap();
}

fn put_the_lock_sidecar_back(database: &Path) {
    test_files::remove_dir(lock_sidecar(database)).unwrap();
    test_files::rename(moved_lock_sidecar(database), lock_sidecar(database)).unwrap();
}

/// The handover: the one lock that the second look at the path runs under is
/// the lock the opened profile keeps. It is never let go and taken again: from
/// that look on a new acquire cannot succeed, the activation still opens its
/// profile, and that profile holds the lock on the very sidecar taken in
/// step 1.
#[test]
fn the_lock_of_the_write_is_the_lock_of_the_opened_profile_with_no_new_acquire() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let looks = Cell::new(0_u32);
    let under_the_lock = RefCell::new(None);
    let second_look_holds_the_lock = |path: &Path| {
        looks.set(looks.get() + 1);
        if looks.get() == 2 {
            *under_the_lock.borrow_mut() = Some(ProfileLock::acquire(&database).map(drop));
            only_the_held_lock_stays_usable(&database);
        }
        real_stat(path)
    };

    let activated = activate_through(
        &drafted,
        &database,
        &Ports {
            files: &PlatformFiles,
            stat: &second_look_holds_the_lock,
        },
    );

    put_the_lock_sidecar_back(&database);
    let profile = activated.unwrap();
    assert!(matches!(
        under_the_lock.take(),
        Some(Err(LockError::AlreadyHeld))
    ));
    assert!(matches!(
        ProfileLock::acquire(&database),
        Err(LockError::AlreadyHeld)
    ));
    drop(profile);
    assert!(ProfileLock::acquire(&database).is_ok());
}

/// Step 1 looks at the path again once the lock is held: a database that
/// appears after the first look (a creator that finished and let the lock go)
/// is refused as a profile that exists, with its files untouched and the
/// draft whole, before any leftover is removed.
#[test]
fn a_database_that_appears_before_the_lock_is_taken_is_refused_under_it() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    test_files::write(&database, b"the database of another creator").unwrap();
    test_files::write(key_file_path(&database), b"their key file").unwrap();
    let drafted = drafted();
    let looks = Cell::new(0_u32);
    let first_look_sees_nothing = |path: &Path| {
        looks.set(looks.get() + 1);
        if looks.get() == 1 {
            Err(io::Error::from(io::ErrorKind::NotFound))
        } else {
            real_stat(path)
        }
    };

    let result = activate_through(
        &drafted,
        &database,
        &Ports {
            files: &PlatformFiles,
            stat: &first_look_sees_nothing,
        },
    );

    assert!(
        matches!(result, Err(ActivationError::AlreadyExists)),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(looks.get(), 2);
    assert_eq!(
        fs::read(&database).unwrap(),
        b"the database of another creator"
    );
    assert_eq!(
        fs::read(key_file_path(&database)).unwrap(),
        b"their key file"
    );
    assert!(still_holds_everything(&drafted));
}

#[test]
fn losing_the_key_file_race_is_already_exists_and_leaves_no_staging_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let failing = Forwarding(Failing {
        create_new: Some(io::ErrorKind::AlreadyExists),
        promote: Promotion::Real,
    });

    let result = activate_with(&drafted, &database, &failing);

    assert!(matches!(result, Err(ActivationError::AlreadyExists)));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
}

/// What the creator that wins the race for the key file has written.
const KEY_FILE_OF_THE_WINNER: &[u8] = b"the key file of the winner";

/// The real file system, except that another creator wins the race for the key
/// file: its file appears right before the exclusive create of this one, which
/// then finds it there.
struct AnotherCreatorWinsTheKeyFile;

impl FileOverrides for AnotherCreatorWinsTheKeyFile {
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            PlatformFiles.create_new_atomically(target, KEY_FILE_OF_THE_WINNER)?;
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }
}

/// At the lost race: the key file that is there
/// is the one of the winner, so the activation removes only its own staging
/// file; the cleanup of a creation that did not finish would remove the key
/// file of the winner.
#[test]
fn losing_the_key_file_race_leaves_the_key_file_of_the_winner() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();

    let result = activate_with(
        &drafted,
        &database,
        &Forwarding(AnotherCreatorWinsTheKeyFile),
    );

    assert!(matches!(result, Err(ActivationError::AlreadyExists)));
    assert_eq!(
        fs::read(key_file_path(&database)).unwrap(),
        KEY_FILE_OF_THE_WINNER
    );
    assert_eq!(names(&directory), ["profile.db.rootkey"]);
    assert!(still_holds_everything(&drafted));
}
