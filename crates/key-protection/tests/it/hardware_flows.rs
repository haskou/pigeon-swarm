// SPDX-License-Identifier: AGPL-3.0-only
//! A profile at the hardware level, over a chip that uses real software keys: its
//! creation, link, unlock, password change, confirmation and removal, and the mark
//! of a question to the chip in each of the three that name a stored key.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
};

use pigeon_crypto::{
    error::LocalProtectionError, factor::FactorError, local_protection::protection::ProtectionLevel,
};
use pigeon_key_protection::{
    change::{PasswordChange, change_password},
    confirm::confirm_password,
    error::KeyProtectionError,
    held_lock::{FileLock, HeldLock},
    open::{OpenIntent, Opened},
    t1_store::T1Store,
    test_support::{
        CountingKeyStore, StoreCall, TestPorts, UnitKeyStore,
        chip::{ChipCall, ChipScript, SoftwareChip},
    },
    tier::FirstRunChoice::{FollowSelection, PasswordOnlyIfStoreCannotAnswer},
};
use pigeon_platform::keystore::{Availability, FactorSourceError, KeyLossReason, TemporaryReason};
use pigeon_store::key_files::ProfileRemoved;

use crate::support::{
    self, KEY_FILE, PASSWORD, Tier, create_at, files_of, key_files, open_at, seed,
};

const NEW_PASSWORD: &str = "a different good password";
const LOCATOR: &str = ".locator-05";
const MARK: &str = ".chip-asked";
const NO_STORE_CALL: Vec<StoreCall> = Vec::new();

/// A profile at the hardware level, with the T1 store that would answer too.
struct Profile {
    directory: tempfile::TempDir,
    path: PathBuf,
    chip: SoftwareChip,
    store: CountingKeyStore,
    ports: TestPorts,
    lock: HeldLock,
    opened: Opened,
}

impl Profile {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let chip = SoftwareChip::new(ChipScript::present());
        let store = Tier::OsKeychain.store();
        let ports = TestPorts::with_store(Box::new(store.clone()))
            .with_security_chip(Box::new(chip.clone()));
        let mut lock = HeldLock::take(&path).unwrap();
        let opened = create_at(&path, &mut lock, &ports, &seed(), PASSWORD).unwrap();
        Self {
            directory,
            path,
            chip,
            store,
            ports,
            lock,
            opened,
        }
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        support::sibling(&self.path, suffix)
    }

    fn unlock(&mut self, password: &str) -> Result<(), KeyProtectionError> {
        open_at(
            &self.path,
            &mut self.lock,
            &self.ports,
            OpenIntent::OpenExisting,
            password,
        )
        .map(drop)
    }

    fn change(&mut self, current: &str, new: &str) -> Result<(), KeyProtectionError> {
        change_password(
            &key_files(&self.path, &self.ports),
            &mut self.lock,
            &PasswordChange { current, new },
            self.opened.protection,
            &self.ports.ports(),
        )
    }

    fn confirm(&mut self, password: &str) -> Result<(), KeyProtectionError> {
        confirm_password(
            &self.path,
            &self.opened.database,
            password.as_bytes(),
            &mut self.lock,
            &self.ports.ports(),
        )
        .map(drop)
    }

    /// The calls of the chip while `run` runs.
    fn calls_of<T>(&mut self, run: impl FnOnce(&mut Self) -> T) -> (T, Vec<ChipCall>) {
        let before = self.chip.calls().len();
        let answer = run(self);
        (answer, self.chip.calls().split_off(before))
    }
}

/// The three operations that ask the chip with a stored key.
#[derive(Debug, Clone, Copy)]
enum Operation {
    Unlock,
    Change,
    Confirm,
}

impl Operation {
    const ALL: [Self; 3] = [Self::Unlock, Self::Change, Self::Confirm];

    /// Runs the operation with the right password, which it leaves the right one.
    fn run(self, profile: &mut Profile) -> Result<(), KeyProtectionError> {
        match self {
            Self::Unlock => profile.unlock(PASSWORD),
            Self::Change => profile.change(PASSWORD, PASSWORD),
            Self::Confirm => profile.confirm(PASSWORD),
        }
    }
}

fn is_temporary(answer: &Result<(), KeyProtectionError>, wanted: TemporaryReason) -> bool {
    matches!(
        answer,
        Err(KeyProtectionError::Protection(LocalProtectionError::Factor(
            FactorError::Temporary(reason)
        ))) if *reason == wanted
    )
}

fn is_wrong_password(answer: &Result<(), KeyProtectionError>) -> bool {
    matches!(
        answer,
        Err(KeyProtectionError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    )
}

fn names_in(directory: &Path) -> Vec<String> {
    files_of(directory).into_keys().collect()
}

/// The chip makes the key and is asked twice; the credential store, which would
/// answer, is asked nothing, no attempt is listed and no mark is written.
#[test]
fn a_new_account_is_at_the_hardware_level_with_its_locator_and_its_key_file() {
    let profile = Profile::new();

    assert_eq!(profile.opened.protection.level(), ProtectionLevel::Hardware);
    let files = key_files(&profile.path, &profile.ports);
    let (key_file, locator) = files.read_for_unlock().unwrap();
    assert_eq!(key_file.factor_kind(), 0x05);
    assert_eq!(locator.map(|locator| locator.kind()), Some(0x05));
    assert_eq!(
        profile.chip.calls(),
        [
            ChipCall::Available,
            ChipCall::NewKey,
            ChipCall::Results,
            ChipCall::Results
        ]
    );
    assert_eq!(profile.store.calls(), NO_STORE_CALL);
    assert_eq!(
        names_in(profile.directory.path()),
        [
            "profile.db",
            "profile.db.locator-05",
            "profile.db.lock",
            "profile.db.rootkey"
        ]
    );
}

#[test]
fn the_password_and_the_chip_open_the_account_and_neither_does_alone() {
    let mut profile = Profile::new();

    let (opened, calls) = profile.calls_of(|profile| profile.unlock(PASSWORD));
    assert!(opened.is_ok(), "{opened:?}");
    assert_eq!(calls, [ChipCall::Results], "availability is not asked");
    assert!(is_wrong_password(&profile.unlock("not the password")));

    let without_a_chip = TestPorts::default();
    let refused = open_at(
        &profile.path,
        &mut profile.lock,
        &without_a_chip,
        OpenIntent::OpenExisting,
        PASSWORD,
    )
    .map(drop);
    assert!(is_temporary(&refused, TemporaryReason::WrongAdapter));
}

/// The key of another profile gives another factor, so the right password fails.
#[test]
fn the_locator_of_another_profile_does_not_open_this_one() {
    let mut profile = Profile::new();
    let another = Profile::new();
    std::fs::copy(another.sibling(LOCATOR), profile.sibling(LOCATOR)).unwrap();

    assert!(is_wrong_password(&profile.unlock(PASSWORD)));
}

#[test]
fn a_password_change_keeps_the_key_of_the_chip_and_refuses_the_old_password() {
    let mut profile = Profile::new();
    let locator = std::fs::read(profile.sibling(LOCATOR)).unwrap();

    let (changed, calls) = profile.calls_of(|profile| profile.change(PASSWORD, NEW_PASSWORD));

    assert!(changed.is_ok(), "{changed:?}");
    assert!(!calls.contains(&ChipCall::NewKey), "{calls:?}");
    assert_eq!(std::fs::read(profile.sibling(LOCATOR)).unwrap(), locator);
    assert!(is_wrong_password(&profile.unlock(PASSWORD)));
    assert!(profile.unlock(NEW_PASSWORD).is_ok());
}

/// The chip that fails while the key is checked gives no account, or under the
/// explicit choice one with the password alone; no locator of the key stays.
#[test]
fn a_new_key_that_fails_at_its_check_is_a_refusal_before_the_first_write() {
    let failing = ChipScript {
        results: Some(FactorSourceError::Temporary(TemporaryReason::Busy)),
        ..ChipScript::present()
    };
    for (choice, level) in [
        (FollowSelection, None),
        (
            PasswordOnlyIfStoreCannotAnswer,
            Some(ProtectionLevel::PasswordOnly),
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let ports = TestPorts::default()
            .with_security_chip(Box::new(SoftwareChip::new(failing)))
            .with_first_run_choice(choice);
        let mut lock = HeldLock::take(&path).unwrap();

        let made = create_at(&path, &mut lock, &ports, &seed(), PASSWORD);

        assert_eq!(made.ok().map(|made| made.protection.level()), level);
        assert!(!support::sibling(&path, LOCATOR).exists(), "{choice:?}");
        assert_eq!(support::sibling(&path, KEY_FILE).exists(), level.is_some());
    }
}

/// No mark: the chip is asked, its answer counts, good or bad, and no mark stays.
#[test]
fn each_operation_gives_the_answer_of_the_chip_and_leaves_no_mark() {
    let lost = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);
    let locked = FactorSourceError::Temporary(TemporaryReason::Busy);
    for operation in Operation::ALL {
        let mut profile = Profile::new();
        for (results, good) in [(None, true), (Some(lost), false), (Some(locked), false)] {
            profile.chip.set_script(ChipScript {
                results,
                ..ChipScript::present()
            });

            let (answer, calls) = profile.calls_of(|profile| operation.run(profile));

            assert_eq!(answer.is_ok(), good, "{operation:?}: {answer:?}");
            assert!(calls.contains(&ChipCall::Results), "{operation:?}");
            assert!(!is_temporary(&answer, TemporaryReason::ServiceInterrupted));
            assert!(!profile.sibling(MARK).exists(), "{operation:?}");
        }
    }
}

/// The program ends in the question: the mark stays, the next call answers without
/// the chip and is never key loss, and the one after it asks again.
#[test]
fn each_operation_ends_the_program_at_most_once_in_a_row() {
    for operation in Operation::ALL {
        let mut profile = Profile::new();
        profile.chip.set_script(ChipScript {
            ends_at_the_results: true,
            ..ChipScript::present()
        });
        let ended = catch_unwind(AssertUnwindSafe(|| operation.run(&mut profile)));
        assert!(ended.is_err(), "{operation:?}");
        assert!(profile.sibling(MARK).exists(), "{operation:?}");

        let (next, calls) = profile.calls_of(|profile| operation.run(profile));
        assert!(
            is_temporary(&next, TemporaryReason::ServiceInterrupted),
            "{operation:?}: {next:?}"
        );
        assert_eq!(calls, [], "{operation:?}: the chip is not asked");
        assert!(!profile.sibling(MARK).exists(), "{operation:?}");

        profile.chip.set_script(ChipScript::present());
        assert!(operation.run(&mut profile).is_ok(), "{operation:?}");
    }
}

/// A folder at the name of the mark cannot be removed and no mark can be written
/// there: the account still opens, or it would be locked for ever.
#[test]
fn a_mark_that_cannot_be_removed_or_written_stops_no_operation() {
    for operation in Operation::ALL {
        let mut profile = Profile::new();
        std::fs::create_dir(profile.sibling(MARK)).unwrap();

        let (answer, calls) = profile.calls_of(|profile| operation.run(profile));

        assert!(answer.is_ok(), "{operation:?}: {answer:?}");
        assert!(calls.contains(&ChipCall::Results), "{operation:?}");
    }
}

/// The mark belongs to the chip: an account with the credential store or the
/// password alone neither obeys nor removes one.
#[test]
fn an_account_without_a_chip_key_does_not_look_at_a_mark() {
    for tier in Tier::ALL {
        let mut profile = support::create(tier);
        std::fs::write(support::sibling(&profile.path, MARK), b"").unwrap();

        let opened = open_at(
            &profile.path,
            &mut profile.lock,
            &profile.ports,
            OpenIntent::OpenExisting,
            PASSWORD,
        );

        assert!(opened.is_ok(), "{tier:?}: {:?}", opened.err());
        assert!(support::sibling(&profile.path, MARK).exists(), "{tier:?}");
    }
}

/// The key ends with its locator: the removal asks the chip nothing and takes the
/// mark away too.
#[test]
fn a_removal_leaves_no_file_of_the_account_and_asks_the_chip_nothing() {
    for marked in [false, true] {
        let mut profile = Profile::new();
        if marked {
            std::fs::write(profile.sibling(MARK), b"").unwrap();
        }
        let files = key_files(&profile.path, &profile.ports);
        let store = T1Store::for_a_test(Box::new(UnitKeyStore));

        let (removed, calls) = profile
            .calls_of(|profile| store.remove_profile(&files, profile.lock.profile_lock().unwrap()));

        assert_eq!(removed, Ok(ProfileRemoved::Complete), "marked: {marked}");
        assert_eq!(calls, [], "marked: {marked}");
        assert_eq!(names_in(profile.directory.path()), ["profile.db.lock"]);
    }
}

/// A chip that is absent leaves the levels of a device without one.
#[test]
fn a_device_without_a_chip_gets_the_level_of_its_credential_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let chip = SoftwareChip::new(ChipScript {
        available: Availability::Absent,
        ..ChipScript::present()
    });
    let ports = TestPorts::with_store(Box::new(Tier::OsKeychain.store()))
        .with_security_chip(Box::new(chip.clone()));
    let mut lock = HeldLock::take(&path).unwrap();

    let made = create_at(&path, &mut lock, &ports, &seed(), PASSWORD).unwrap();

    assert_eq!(made.protection.level(), ProtectionLevel::SystemLogin);
    assert_eq!(chip.calls(), [ChipCall::Available]);
}
