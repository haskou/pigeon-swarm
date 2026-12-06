// SPDX-License-Identifier: AGPL-3.0-only
//! The lock sidecar and the access control list of macOS (`key_files/acl.rs`): a directory whose
//! list may grant access is refused before the sidecar is created, and a sidecar that is there
//! already loses the entries of its own list once it is open. Calls the private opener, so it runs
//! with the target gate closed.

use std::io;

use super::open_sidecar;
use crate::key_files::acl::tests::on_macos::{INHERITABLE_ALLOW, entries_of, plant};

#[test]
fn the_lock_sidecar_refuses_a_directory_with_an_allow_entry() {
    let directory = tempfile::tempdir().expect("tempdir");
    plant(directory.path(), INHERITABLE_ALLOW);
    let sidecar = directory.path().join("profile.db.lock");

    let refusal = open_sidecar(&sidecar).expect_err("refused");

    assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
    assert!(!sidecar.exists(), "no sidecar is created");
}

#[test]
fn a_sidecar_that_is_there_loses_a_planted_entry() {
    let directory = tempfile::tempdir().expect("tempdir");
    let sidecar = directory.path().join("profile.db.lock");
    crate::test_files::write(&sidecar, b"").expect("an earlier sidecar");
    plant(&sidecar, "everyone allow read");

    drop(open_sidecar(&sidecar).expect("opened"));

    assert_eq!(entries_of(&sidecar), []);
}

/// F8 on macOS: a sidecar name linked to another file is refused, and that file keeps the entry
/// of its list (the clear of the sidecar never reaches it).
#[test]
fn a_symlinked_sidecar_leaves_the_list_of_its_target_alone() {
    let directory = crate::data_dir::private_tempdir().expect("tempdir");
    let unrelated = directory.path().join("unrelated");
    crate::test_files::write(&unrelated, b"not a sidecar").expect("unrelated file");
    plant(&unrelated, "user:nobody allow read");
    let sidecar = directory.path().join("p2.db.lock");
    crate::test_files::symlink(&unrelated, &sidecar).expect("symlink");

    assert!(
        open_sidecar(&sidecar).is_err(),
        "a linked sidecar is refused"
    );
    assert_eq!(
        entries_of(&unrelated),
        [pigeon_darwin::acl::EntryTag::Allow],
        "the target keeps its entry"
    );
}
