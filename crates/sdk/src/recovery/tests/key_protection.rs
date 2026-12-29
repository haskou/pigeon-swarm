// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of the profile a recovery makes: a recovery without
//! the password-only choice follows the selection of the store, so a T1 set-up
//! that the store of the attempt list refuses is an error, never a quiet T2
//! profile.
//!
//! The T1 store is the counting store of `profile::test_environment`, installed
//! on the thread of the test while the recovery begins, so the environment that
//! `begin_recovery` makes, and the candidate carries to `activate`, holds it.
//! Real Argon2id and a real `SQLCipher` file; only the transport is a double.

use super::*;
use crate::profile::test_environment::a_locked_store;
use crate::{
    new_device_draft::ProfileEnvironment,
    profile::{
        FirstRunChoice, KeyStoreClass, Profile, ProfileError,
        test_environment::{CountingKeyStore, Script, with_key_store, with_security_chip},
    },
    recovery::begin_recovery_in,
};
use pigeon_key_protection::test_support::chip::{ChipCall, ChipScript, SoftwareChip};
use pigeon_test_support::files;

const PASSWORD: &[u8] = b"a password for the recovery key protection tests";

/// The suffix of the T1 attempt list beside the database.
const ATTEMPT_LIST: &str = ".t1-attempts";

#[test]
fn a_recovery_follows_the_selection_and_a_refused_t1_record_is_an_error_not_a_t2_profile() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    // The store answers, so the check passes and the T1 chain starts; the damaged
    // list then refuses the record of the attempt before anything else is written.
    files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let store = CountingKeyStore::new(Script::present());
    let node = OneNode::answering(vec![]);

    let activated = with_key_store(&store, || {
        let candidate = runtime.block_on(candidate());
        runtime.block_on(candidate.activate(&node, &path, PASSWORD, 0, &TestClock))
    });

    let Err(RecoveryError::Profile(refused)) = activated else {
        panic!("the activation must be refused by the profile");
    };
    assert!(
        matches!(refused, ProfileError::KeyStoreSetUp(_)),
        "{refused}"
    );
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert!(!sibling(&path, KEY_FILE).exists(), "no T2 key file");
    assert!(!path.exists(), "no database");
}

/// A candidate of the account of `SEED` begun in an environment that carries
/// `choice`: the one place `activate` reads the first-run choice from.
fn candidate_choosing_on(
    runtime: &tokio::runtime::Runtime,
    choice: FirstRunChoice,
) -> RecoveryCandidate {
    let (doc, list) = records(SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    let environment = ProfileEnvironment::for_open().with_first_run_choice(choice);
    runtime
        .block_on(begin_recovery_in(
            &node,
            "unused: the double needs no address",
            SEED,
            environment,
        ))
        .unwrap()
}

#[test]
fn a_locked_store_refuses_a_recovery_whose_environment_follows_the_selection() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = a_locked_store();
    let node = OneNode::answering(vec![]);

    let activated = with_key_store(&store, || {
        let candidate = candidate_choosing_on(&runtime, FirstRunChoice::FollowSelection);
        runtime.block_on(candidate.activate(&node, &path, PASSWORD, 0, &TestClock))
    });

    let Err(RecoveryError::Profile(refused)) = activated else {
        panic!("the activation must be refused by the profile");
    };
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(node.connections(), 0, "nothing was sent");
    assert!(!path.exists(), "no database");
}

#[test]
fn a_locked_store_does_not_refuse_a_recovery_whose_environment_carries_the_choice() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = a_locked_store();
    // The double serves nothing, so the publication fails after the profile was
    // made: the node was reached, which only a profile that was made allows.
    let node = OneNode::answering(vec![]);

    let activated = with_key_store(&store, || {
        let candidate =
            candidate_choosing_on(&runtime, FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);
        runtime.block_on(candidate.activate(&node, &path, PASSWORD, 0, &TestClock))
    });

    assert!(
        !matches!(activated, Err(RecoveryError::Profile(_))),
        "the profile was made on T2"
    );
    assert_eq!(node.connections(), 1, "the profile was made, then the node");
}

/// A discarded profile takes its item out of the store it was made with, the
/// choice of its environment (ADR 0008 section 2.13 rule (a)).
#[test]
fn a_discarded_profile_removes_its_item_from_the_store_it_was_made_with() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = CountingKeyStore::new(Script::present());

    with_key_store(&store, || {
        let environment = ProfileEnvironment::for_open()
            .test_cost()
            .with_real_key_store();
        let profile =
            Profile::open_or_create_in(&path, PASSWORD, SEED.as_bytes(), &environment).unwrap();
        assert_eq!(store.item_names().len(), 1, "the profile has its item");

        crate::recovery::discard::discard_new_profile(profile);
    });

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert!(!path.exists(), "the database is gone");
}

/// The recovered account is made at the level of the chip: the publication fails
/// after the profile was made, and the kind of its key file was on the disk.
#[test]
fn a_recovery_on_a_device_with_a_security_chip_makes_its_key_in_the_chip() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let chip = SoftwareChip::new(ChipScript::present());
    let node = OneNode::answering(vec![]);

    let activated = with_security_chip(&chip, || {
        let candidate = candidate_choosing_on(&runtime, FirstRunChoice::FollowSelection);
        runtime.block_on(candidate.activate(&node, &path, PASSWORD, 0, &TestClock))
    });

    assert!(
        !matches!(activated, Err(RecoveryError::Profile(_))),
        "{:?}",
        activated.err()
    );
    assert_eq!(node.connections(), 1, "the profile was made before it");
    assert_eq!(
        chip.calls(),
        [
            // The check before the node is reached, then the creation.
            ChipCall::Available,
            ChipCall::Available,
            ChipCall::NewKey,
            ChipCall::Results,
            ChipCall::Results
        ]
    );
}
