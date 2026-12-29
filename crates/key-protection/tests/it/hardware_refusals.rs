// SPDX-License-Identifier: AGPL-3.0-only
//! A first run and a link on a device whose security chip gives no key: the
//! refusal of ADR 0008 section 2.3 rule 3, and the password alone only under the
//! explicit choice of the person.

use pigeon_crypto::{
    error::LocalProtectionError, factor::FactorError,
    local_protection::protection::ProtectionLevel, password::Password,
};
use pigeon_key_protection::{
    draft::new_draft,
    error::KeyProtectionError,
    held_lock::HeldLock,
    plan::offered_level,
    set_up::{DraftKeys, begin_linked},
    staged::KeyFileTier,
    test_support::{
        CountingKeyStore, StoreCall, TestPorts,
        chip::{ChipCall, ChipScript, SoftwareChip},
    },
    tier::FirstRunChoice::{self, FollowSelection, PasswordOnlyIfStoreCannotAnswer},
};
use pigeon_platform::{
    keystore::{Availability, FactorSourceError, TemporaryReason},
    profile_lock::ProfileLock,
};

use crate::support::{self, PASSWORD, Tier, create_at, files_of, key_files, seed};

const NO_CALL: Vec<StoreCall> = Vec::new();
/// The reason of every failure of these tests.
const REASON: TemporaryReason = TemporaryReason::ServiceInterrupted;
const FAILED: FactorSourceError = FactorSourceError::Temporary(REASON);

/// A chip that gives `available` and then fails to make a key.
fn a_chip_without_a_key(available: Availability) -> SoftwareChip {
    SoftwareChip::new(ChipScript {
        available,
        new_key: Some(FAILED),
        ..ChipScript::present()
    })
}

fn keys_asked(chip: &SoftwareChip) -> usize {
    let is_a_key = |call: &&ChipCall| **call == ChipCall::NewKey;
    chip.calls().iter().filter(is_a_key).count()
}

/// A chip that fails when it is asked whether it is there, and one that says it is
/// and fails to make the key; with the keys each is asked for.
fn failing_chips() -> [(SoftwareChip, usize); 2] {
    [
        (a_chip_without_a_key(Availability::Temporary(REASON)), 0),
        (a_chip_without_a_key(Availability::Present), 1),
    ]
}

/// Ports with `chip` and a T1 store that would answer.
fn ports_with(chip: &SoftwareChip, choice: FirstRunChoice) -> (TestPorts, CountingKeyStore) {
    let store = Tier::OsKeychain.store();
    let ports = TestPorts::with_store(Box::new(store.clone()))
        .with_security_chip(Box::new(chip.clone()))
        .with_first_run_choice(choice);
    (ports, store)
}

fn is_the_failure(error: &KeyProtectionError) -> bool {
    matches!(
        error,
        KeyProtectionError::Protection(LocalProtectionError::Factor(FactorError::Temporary(
            REASON
        )))
    )
}

/// Without the choice the person tries again: no key file, no database and no
/// question to the credential store, which would give a lower level.
#[test]
fn a_chip_that_gives_no_key_stops_a_new_account_with_nothing_written() {
    for (chip, asked) in failing_chips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let (ports, store) = ports_with(&chip, FollowSelection);
        let mut lock = HeldLock::take(&path).unwrap();
        let before = files_of(directory.path());

        let made = create_at(&path, &mut lock, &ports, &seed(), PASSWORD);

        assert!(is_the_failure(&made.err().expect("no account is made")));
        assert_eq!(files_of(directory.path()), before);
        assert_eq!(keys_asked(&chip), asked);
        assert_eq!(store.calls(), NO_CALL);
    }
}

#[test]
fn the_explicit_choice_makes_a_password_only_account_when_the_chip_gives_no_key() {
    for (chip, asked) in failing_chips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let (ports, store) = ports_with(&chip, PasswordOnlyIfStoreCannotAnswer);
        let mut lock = HeldLock::take(&path).unwrap();

        let made = create_at(&path, &mut lock, &ports, &seed(), PASSWORD).unwrap();

        assert_eq!(made.protection.level(), ProtectionLevel::PasswordOnly);
        let (key_file, locator) = key_files(&path, &ports).read_for_unlock().unwrap();
        assert_eq!(key_file.factor_kind(), 0x20);
        assert!(locator.is_none());
        assert_eq!(keys_asked(&chip), asked);
        assert_eq!(store.calls(), NO_CALL);
    }
}

#[test]
fn a_link_of_a_new_device_follows_the_same_two_answers() {
    let draft_ports = TestPorts::default();
    let draft = new_draft(PASSWORD, &seed(), &draft_ports.ports()).unwrap();
    let password = Password::for_set(PASSWORD).unwrap();
    let keys = DraftKeys {
        root_key: &draft.wrapped_root_key,
        database_key: &draft.wrapped_database_key,
        password: &password,
    };
    for (chip, asked) in failing_chips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linked.db");
        let mut lock = ProfileLock::acquire(&path).unwrap();
        let before = files_of(directory.path());

        let (ports, store) = ports_with(&chip, FollowSelection);
        let files = support::key_files(&path, &ports);
        let refused = begin_linked(&files, &mut lock, &keys, &ports.ports());
        assert!(is_the_failure(&refused.err().expect("no tier is given")));
        assert_eq!(keys_asked(&chip), asked);

        let (ports, _) = ports_with(&chip, PasswordOnlyIfStoreCannotAnswer);
        let chosen = begin_linked(&files, &mut lock, &keys, &ports.ports());
        assert!(matches!(chosen, Ok(KeyFileTier::PasswordOnly { .. })));

        assert_eq!(files_of(directory.path()), before, "nothing is written");
        assert_eq!(store.calls(), NO_CALL);
    }
}

/// What the first run shows before anything is made: the hardware level when the
/// chip is there, no level when it cannot answer; the credential store is asked
/// only on a device without a chip.
#[test]
fn the_offered_level_follows_the_answer_of_the_chip() {
    for (available, level, asked) in [
        (Availability::Present, Some(ProtectionLevel::Hardware), 0),
        (Availability::Temporary(REASON), None, 0),
        (Availability::Absent, Some(ProtectionLevel::SystemLogin), 1),
    ] {
        let chip = a_chip_without_a_key(available);
        let (ports, store) = ports_with(&chip, FollowSelection);

        assert_eq!(offered_level(&ports.ports()), level, "{available:?}");
        assert_eq!(store.calls().len(), asked, "{available:?}");
        assert_eq!(keys_asked(&chip), 0, "{available:?}: an offer makes no key");
    }
}
