// SPDX-License-Identifier: AGPL-3.0-only
//! The open chain: what a creation refuses and clears before it writes, what an
//! unlock changes only after it succeeded, and what the last step of an open
//! removes and only under the lock.

use std::os::unix::fs::PermissionsExt;

use pigeon_crypto::password::Password;
use pigeon_key_protection::{
    error::KeyProtectionError,
    held_lock::HeldLock,
    open::{Creation, OpenIntent, clean_up_after_open, unlock_or_create},
    test_support::{CountingKeyStore, Crash, Script, TestPorts},
};
use pigeon_platform::keystore::Availability;
use pigeon_store::{
    database::Database,
    error::{KeyFileError, StoreError},
};

use crate::support::{
    self, KEY_FILE, PASSWORD, Profile, Tier, files_of, key_files, listed, open_at, seed, sibling,
};

const STRAY_KIND: u8 = 0x01;

fn stray_locator(path: &std::path::Path) -> std::path::PathBuf {
    sibling(path, &format!(".locator-{STRAY_KIND:02x}"))
}

fn mode_of(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_wider_key_file_mode_is_set_back_only_after_a_successful_unlock() {
    let mut profile = support::create(Tier::PasswordOnly);
    let key_file = sibling(&profile.path, KEY_FILE);
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();

    let refused = open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        "another password",
    );
    assert!(refused.is_err());
    assert_eq!(
        mode_of(&key_file),
        0o644,
        "a refused unlock sets nothing back"
    );

    open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap();
    assert_eq!(mode_of(&key_file), 0o600);
}

#[test]
fn a_creation_over_a_database_file_refuses_before_any_write() {
    for tier in Tier::ALL {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        std::fs::write(&path, b"a file that is no profile").unwrap();
        let store = tier.store();
        let ports = TestPorts::with_store(Box::new(store.clone()));
        let mut lock = HeldLock::take(&path).unwrap();

        let refused = support::create_at(&path, &mut lock, &ports, &seed(), PASSWORD);

        assert!(
            matches!(
                refused,
                Err(KeyProtectionError::Store(
                    StoreError::StorageMissingOrPresent
                ))
            ),
            "{tier:?}: {:?}",
            refused.err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"a file that is no profile");
        assert!(!sibling(&path, KEY_FILE).exists(), "{tier:?}: no key file");
        assert!(
            !sibling(&path, ".creating").exists(),
            "{tier:?}: no staging file"
        );
        assert_eq!(listed(&path), None, "{tier:?}: no attempt was recorded");
        assert_eq!(store.item_names(), Vec::<Vec<u8>>::new(), "{tier:?}");
    }
}

#[test]
fn a_stale_staging_file_goes_before_the_creation_writes_its_own() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    std::fs::write(sibling(&path, ".creating"), b"left by a crash").unwrap();
    let ports = TestPorts::default();
    let mut lock = HeldLock::take(&path).unwrap();

    let opened = support::create_at(&path, &mut lock, &ports, &seed(), PASSWORD).unwrap();

    assert!(!sibling(&path, ".creating").exists());
    opened.database.put("a", b"b").unwrap();
    assert_eq!(opened.database.get("a").unwrap().unwrap().to_vec(), b"b");
}

/// The files of a creation that did not finish: the key file of a profile beside
/// the staging database of its creation, with no database.
fn leave_an_incomplete_creation(profile: Profile) -> (tempfile::TempDir, std::path::PathBuf) {
    let Profile {
        directory,
        path,
        opened,
        lock,
        ..
    } = profile;
    drop(opened);
    drop(lock);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(sibling(&path, ".creating"), b"the staging database").unwrap();
    (directory, path)
}

#[test]
fn an_incomplete_creation_is_cleared_before_any_unlock_by_an_open_that_may_create() {
    let (directory, path) = leave_an_incomplete_creation(support::create(Tier::PasswordOnly));
    let ports = TestPorts::default();
    let mut lock = HeldLock::take(&path).unwrap();
    let records = |database: &Database, key: &pigeon_key_protection::handle::RootKeyHandle| {
        key.bind_with_seed(database, &seed())
    };

    let opened = unlock_or_create(
        &key_files(&path, &ports),
        &mut lock,
        &path,
        "a password the leftover never had",
        OpenIntent::OpenOrCreate,
        Some(&Creation {
            seed: &seed(),
            records: &records,
        }),
        &ports.ports(),
    )
    .unwrap();

    assert!(opened.token.is_none(), "a creation has no unlock token");
    assert!(!sibling(&path, ".creating").exists());
    drop((opened, lock));
    let mut again = HeldLock::take(&path).unwrap();
    open_at(
        &path,
        &mut again,
        &ports,
        OpenIntent::OpenExisting,
        "a password the leftover never had",
    )
    .unwrap();
    drop(directory);
}

#[test]
fn an_open_that_never_creates_refuses_an_incomplete_creation_and_removes_nothing() {
    let (directory, path) = leave_an_incomplete_creation(support::create(Tier::PasswordOnly));
    let before = files_of(directory.path());
    let ports = TestPorts::default();
    let mut lock = HeldLock::take(&path).unwrap();

    let refused = open_at(&path, &mut lock, &ports, OpenIntent::OpenExisting, PASSWORD);

    assert!(matches!(
        refused,
        Err(KeyProtectionError::IncompleteCreation)
    ));
    assert_eq!(files_of(directory.path()), before);
}

#[test]
fn a_handle_without_the_lock_clears_nothing_and_creates_nothing() {
    let (directory, path) = leave_an_incomplete_creation(support::create(Tier::PasswordOnly));
    let before = files_of(directory.path());
    let ports = TestPorts::default();
    let mut shared = HeldLock::shared_for_tests();
    let records = |_: &Database, _: &pigeon_key_protection::handle::RootKeyHandle| Ok(());

    let refused = unlock_or_create(
        &key_files(&path, &ports),
        &mut shared,
        &path,
        "a password the leftover never had",
        OpenIntent::OpenOrCreate,
        Some(&Creation {
            seed: &seed(),
            records: &records,
        }),
        &ports.ports(),
    );

    assert!(refused.is_err());
    assert_eq!(files_of(directory.path()), before);
}

#[test]
fn an_open_creates_only_with_a_caller_seed_and_a_new_creation_never_over_a_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let ports = TestPorts::default();
    let mut lock = HeldLock::take(&path).unwrap();

    let without_a_seed = open_at(&path, &mut lock, &ports, OpenIntent::OpenOrCreate, PASSWORD);
    let existing = open_at(&path, &mut lock, &ports, OpenIntent::OpenExisting, PASSWORD);
    assert!(matches!(
        without_a_seed,
        Err(KeyProtectionError::Store(StoreError::KeyFile(
            KeyFileError::NoProfile
        )))
    ));
    assert!(matches!(
        existing,
        Err(KeyProtectionError::Store(StoreError::KeyFile(
            KeyFileError::NoProfile
        )))
    ));
    assert!(
        files_of(directory.path())
            .keys()
            .all(|name| name.contains("lock"))
    );

    drop(lock);
    let mut profile = support::create(Tier::PasswordOnly);
    let again = support::create_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        &seed(),
        PASSWORD,
    );
    assert!(matches!(again, Err(KeyProtectionError::AlreadyExists)));
}

#[test]
fn the_last_step_removes_a_locator_of_another_kind_only_with_a_token_under_the_held_lock() {
    let mut profile = support::create(Tier::PasswordOnly);
    let token = open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap()
    .token;
    assert!(token.is_some());
    let stray = stray_locator(&profile.path);
    std::fs::write(&stray, b"left by a crash").unwrap();
    let files = key_files(&profile.path, &profile.ports);

    clean_up_after_open(&files, &mut profile.lock, None, &profile.ports.ports());
    assert!(stray.exists(), "no token proves no unlock");
    clean_up_after_open(
        &files,
        &mut HeldLock::shared_for_tests(),
        token,
        &profile.ports.ports(),
    );
    assert!(stray.exists(), "a handle without the lock removes nothing");
    clean_up_after_open(&files, &mut profile.lock, token, &profile.ports.ports());
    assert!(!stray.exists());
}

#[test]
fn a_locator_of_another_kind_goes_when_the_lock_holder_opens_and_stays_after_a_refusal() {
    let mut profile = support::create(Tier::PasswordOnly);
    let stray = stray_locator(&profile.path);
    std::fs::write(&stray, b"left by a crash").unwrap();

    let refused = open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        "another password",
    );
    assert!(refused.is_err());
    assert!(
        stray.exists(),
        "a refused open leaves every file as it found it"
    );

    let opened = open_at(
        &profile.path,
        &mut profile.lock,
        &profile.ports,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap();
    assert!(stray.exists(), "the unlock itself removes nothing");
    clean_up_after_open(
        &key_files(&profile.path, &profile.ports),
        &mut profile.lock,
        opened.token,
        &profile.ports.ports(),
    );
    assert!(!stray.exists());
}

#[test]
fn a_handle_without_the_lock_removes_no_locator_at_an_open() {
    let profile = support::create(Tier::PasswordOnly);
    let stray = stray_locator(&profile.path);
    std::fs::write(&stray, b"left by a crash").unwrap();

    let opened = open_at(
        &profile.path,
        &mut HeldLock::shared_for_tests(),
        &profile.ports,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .unwrap();
    clean_up_after_open(
        &key_files(&profile.path, &profile.ports),
        &mut HeldLock::shared_for_tests(),
        opened.token,
        &profile.ports.ports(),
    );

    assert!(stray.exists());
}

#[test]
fn the_clean_up_after_an_open_removes_an_item_an_earlier_attempt_left_and_only_under_the_lock() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheReply);
    let store = CountingKeyStore::new(script);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        support::create_over(&path, &store, &pigeon_store::key_files::PlatformFiles)
    }));
    assert!(crashed.is_err(), "the scripted crash did not happen");
    let name = support::created_name(&store);
    assert_eq!(store.item_names(), vec![name.clone()]);
    store.set_script(Script::answering(Availability::Absent));
    let created = support::reopen_or_create(&path, &store);
    store.set_script(Script::present());

    support::open_and_clean_up(&path, &store, HeldLock::shared_for_tests()).unwrap();
    assert_eq!(
        store.item_names(),
        vec![name],
        "a handle without the lock cleans nothing"
    );
    drop(created);
    support::open_and_clean_up(&path, &store, HeldLock::take(&path).unwrap()).unwrap();

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
    assert_eq!(store.count(support::is_remove), 1);
}

#[test]
fn a_password_that_cannot_be_set_is_refused_before_the_store_is_asked() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = Tier::OsKeychain.store();
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let mut lock = HeldLock::take(&path).unwrap();

    let refused = support::create_at(&path, &mut lock, &ports, &seed(), "");

    assert!(matches!(refused, Err(KeyProtectionError::Password(_))));
    assert!(Password::for_set("").is_err());
    assert_eq!(store.calls().len(), 0, "no store call: {:?}", store.calls());
}

#[test]
fn an_open_that_never_creates_makes_nothing_even_when_a_creation_is_given() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let ports = TestPorts::default();
    let mut lock = HeldLock::take(&path).unwrap();
    let seed = seed();
    let records = |_: &Database, _: &pigeon_key_protection::handle::RootKeyHandle| Ok(());
    let before = files_of(directory.path());

    let refused = unlock_or_create(
        &key_files(&path, &ports),
        &mut lock,
        &path,
        PASSWORD,
        OpenIntent::OpenExisting,
        Some(&Creation {
            seed: &seed,
            records: &records,
        }),
        &ports.ports(),
    );

    assert!(
        matches!(
            refused,
            Err(KeyProtectionError::Store(StoreError::KeyFile(
                KeyFileError::NoProfile
            )))
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(files_of(directory.path()), before);
    assert!(!path.exists());
    assert!(!sibling(&path, KEY_FILE).exists());
}

#[test]
fn a_widened_key_file_is_reported_once_and_an_owner_only_one_is_not() {
    let mut profile = support::create(Tier::PasswordOnly);
    let key_file = sibling(&profile.path, KEY_FILE);

    let (owner_only, quiet) = support::log::capture(|| {
        open_at(
            &profile.path,
            &mut profile.lock,
            &profile.ports,
            OpenIntent::OpenExisting,
            PASSWORD,
        )
        .unwrap()
    });
    drop(owner_only);
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (_opened, widened) = support::log::capture(|| {
        open_at(
            &profile.path,
            &mut profile.lock,
            &profile.ports,
            OpenIntent::OpenExisting,
            PASSWORD,
        )
        .unwrap()
    });

    let says_wide =
        |event: &&support::log::Logged| event.text.contains("readable beyond its owner");
    assert_eq!(quiet.iter().filter(says_wide).count(), 0, "{quiet:?}");
    let reported: Vec<_> = widened.iter().filter(says_wide).collect();
    assert_eq!(reported.len(), 1, "{widened:?}");
    assert_eq!(reported[0].level, tracing::Level::WARN);
}
