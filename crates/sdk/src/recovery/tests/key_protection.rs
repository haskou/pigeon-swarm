// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of the profile a recovery makes (card PS-959, holder
//! SL-HOLD-PS959-r3; mutation control PS-994, mutant n14): a recovery without
//! the password-only choice follows the selection of the store, so a T1 set-up
//! that the store of the attempt list refuses is an error, never a quiet T2
//! profile.
//!
//! The T1 store is the counting store of `profile::test_environment`, installed
//! on the thread of the test while the recovery begins, so the environment that
//! `begin_recovery` makes, and the candidate carries to `activate`, holds it.
//! Real Argon2id and a real `SQLCipher` file; only the transport is a double.

use super::*;
use crate::{
    profile::{
        KeyStoreClass, ProfileError,
        test_environment::{CountingKeyStore, Script, with_key_store},
    },
    test_files,
};

const PASSWORD: &[u8] = b"a password for the recovery key protection tests";

/// The suffix of the T1 attempt list beside the database (PS-967).
const ATTEMPT_LIST: &str = ".t1-attempts";
/// The suffix of the key file beside the database (ADR 0008 section 2.10).
const KEY_FILE: &str = ".rootkey";

fn sibling(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}{suffix}", path.display()))
}

/// A candidate of the account of `SEED` that found its first device listed.
fn candidate_on(runtime: &tokio::runtime::Runtime) -> RecoveryCandidate {
    let (doc, list) = records(SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    runtime.block_on(begin(&node, SEED)).unwrap()
}

#[test]
fn a_recovery_follows_the_selection_and_a_refused_t1_record_is_an_error_not_a_t2_profile() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    // The store answers, so the check passes and the T1 chain starts; the damaged
    // list then refuses the record of the attempt before anything else is written.
    test_files::write(sibling(&path, ATTEMPT_LIST), b"not a list").unwrap();
    let store = CountingKeyStore::new(Script::present());
    let node = OneNode::answering(vec![]);

    let activated = with_key_store(&store, || {
        let candidate = candidate_on(&runtime);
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
