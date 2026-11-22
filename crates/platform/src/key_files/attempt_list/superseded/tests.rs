// SPDX-License-Identifier: AGPL-3.0-only
//! The superseded-name writer on real files under a real profile lock (holder
//! SL-HOLD-PS843-r2 note 4/6, cases P13 to P20; mutants n5 to n10 of note 5/6).

use std::fs;
use std::path::{Path, PathBuf};

use super::super::{AttemptList, MAX_NAME_LEN, record_attempt};
use super::*;
use crate::key_files::SiblingFile;
use crate::keystore::PreparedLocator;
use crate::profile_lock::ProfileLock;

/// A held lock of `profile.db` in a temporary directory, and the path of its list.
fn locked_profile() -> (tempfile::TempDir, ProfileLock, PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("lock");
    let list = fs::canonicalize(directory.path())
        .expect("canonical directory")
        .join("profile.db.t1-attempts");
    (directory, lock, list)
}

fn name(byte: u8) -> KeyLocator {
    KeyLocator::new(vec![byte; 4])
}

fn supersede(lock: &mut ProfileLock, name: &KeyLocator) -> Result<(), RecordAttemptError> {
    record_superseded_name(lock.sibling_target(SiblingFile::AttemptList), name)
}

fn record(lock: &mut ProfileLock, byte: u8) {
    drop(
        record_attempt(
            lock.sibling_target(SiblingFile::AttemptList),
            PreparedLocator::for_tests(name(byte)),
        )
        .expect("an attempt"),
    );
}

/// The `(origin byte, name)` pairs of the list at `list`, in order.
fn entries_of(list: &Path) -> Vec<(AttemptOrigin, Vec<u8>)> {
    AttemptList::decode(&fs::read(list).expect("the list"))
        .expect("a canonical list")
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;
const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

/// P13, mutant n5's neighbour: no file gives one entry; an existing list gets the
/// name last, its other entries byte-equal.
#[test]
fn a_superseded_name_is_appended_with_origin_two() {
    let (_directory, mut lock, list) = locked_profile();
    supersede(&mut lock, &name(1)).expect("a first entry");
    assert_eq!(entries_of(&list), [(SUPERSEDED, name(1).bytes().to_vec())]);

    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    let before = fs::read(&list).expect("the list");

    supersede(&mut lock, &name(3)).expect("appended");

    let after = fs::read(&list).expect("the list");
    assert_eq!(
        &after[2..before.len()],
        &before[2..],
        "earlier entries kept"
    );
    assert_eq!(
        entries_of(&list),
        [
            (ATTEMPT, name(1).bytes().to_vec()),
            (ATTEMPT, name(2).bytes().to_vec()),
            (SUPERSEDED, name(3).bytes().to_vec()),
        ]
    );
}

/// P14, mutant n5.
#[test]
fn a_superseded_name_already_listed_is_not_written_again() {
    let (directory, mut lock, list) = locked_profile();
    supersede(&mut lock, &name(1)).expect("first");
    let before = fs::read(&list).expect("the list");

    supersede(&mut lock, &name(1)).expect("already listed");

    assert_eq!(fs::read(&list).expect("kept"), before);
    let left: Vec<_> = fs::read_dir(directory.path())
        .expect("listing")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|file| file.to_string_lossy().contains(".tmp"))
        .collect();
    assert!(left.is_empty(), "no temporary left: {left:?}");
}

/// P15, mutant n6.
#[test]
fn an_attempt_entry_that_is_superseded_keeps_its_place_with_origin_two() {
    let (_directory, mut lock, list) = locked_profile();
    for byte in 1..=3 {
        record(&mut lock, byte);
    }

    supersede(&mut lock, &name(2)).expect("rewritten in place");

    assert_eq!(
        entries_of(&list),
        [
            (ATTEMPT, name(1).bytes().to_vec()),
            (SUPERSEDED, name(2).bytes().to_vec()),
            (ATTEMPT, name(3).bytes().to_vec()),
        ]
    );
}

/// P16, mutant n7.
#[test]
fn a_full_list_refuses_a_new_superseded_name_and_still_rewrites_a_listed_one() {
    let (_directory, mut lock, list) = locked_profile();
    for byte in 1..=8 {
        record(&mut lock, byte);
    }
    let full = fs::read(&list).expect("the list");

    assert_eq!(
        supersede(&mut lock, &name(9)),
        Err(RecordAttemptError::Full)
    );
    assert_eq!(fs::read(&list).expect("kept"), full);

    supersede(&mut lock, &name(5)).expect("a listed name in a full list");
    let entries = entries_of(&list);
    assert_eq!(entries.len(), 8);
    assert_eq!(entries[4], (SUPERSEDED, name(5).bytes().to_vec()));
    assert!(
        entries
            .iter()
            .enumerate()
            .all(|(index, (origin, _))| index == 4 || *origin == ATTEMPT)
    );
}

/// P17, mutant n8.
#[test]
fn a_malformed_list_refuses_a_superseded_name_and_is_kept_byte_for_byte() {
    let (_directory, mut lock, list) = locked_profile();
    let malformed = vec![1, 2, 1, 0, 1, b'a', 1, 0, 1, b'a'];
    crate::test_files::write(&list, &malformed).expect("plant");

    assert_eq!(
        supersede(&mut lock, &KeyLocator::new(b"a".to_vec())),
        Err(RecordAttemptError::Malformed)
    );
    assert_eq!(fs::read(&list).expect("kept"), malformed);

    let oversized = vec![1_u8; super::super::ATTEMPT_LIST_MAX_LEN + 1];
    crate::test_files::write(&list, &oversized).expect("plant");
    assert_eq!(
        supersede(&mut lock, &name(1)),
        Err(RecordAttemptError::Malformed)
    );
    assert_eq!(fs::read(&list).expect("kept"), oversized);
}

/// P18, mutant n9: a directory at the list path would fail any read, so an
/// answer of `WrongTarget` proves the role was checked before any I/O.
#[test]
fn the_superseded_writer_refuses_a_target_of_another_role_before_any_io() {
    let (directory, mut lock, list) = locked_profile();
    crate::test_files::create_dir(&list).expect("a directory where the list would be");
    let before = fs::read_dir(directory.path()).expect("list").count();

    for other in [
        SiblingFile::KeyFile,
        SiblingFile::Locator(0x10),
        SiblingFile::Staging,
    ] {
        assert_eq!(
            record_superseded_name(lock.sibling_target(other), &name(1)),
            Err(RecordAttemptError::WrongTarget)
        );
    }
    assert_eq!(
        record_superseded_name(lock.database_target(), &name(1)),
        Err(RecordAttemptError::WrongTarget)
    );
    let after = fs::read_dir(directory.path()).expect("list").count();
    assert_eq!(after, before, "no file appears");
}

/// P19, mutant n10: 0 and 4097 bytes are refused, whether the list is absent or
/// holds an entry; 4096 bytes is listed.
#[test]
fn a_superseded_name_outside_the_length_bound_is_refused_with_nothing_written() {
    let (_directory, mut lock, list) = locked_profile();
    let out_of_bound = || {
        [
            KeyLocator::new(Vec::new()),
            KeyLocator::new(vec![7_u8; MAX_NAME_LEN + 1]),
        ]
    };
    for refused in out_of_bound() {
        assert_eq!(
            supersede(&mut lock, &refused),
            Err(RecordAttemptError::Malformed)
        );
        assert!(!list.exists(), "an absent list stays absent");
    }
    supersede(&mut lock, &KeyLocator::new(vec![7_u8; MAX_NAME_LEN])).expect("at the bound");
    let before = fs::read(&list).expect("the list");
    for refused in out_of_bound() {
        assert_eq!(
            supersede(&mut lock, &refused),
            Err(RecordAttemptError::Malformed)
        );
        assert_eq!(fs::read(&list).expect("kept"), before);
    }
}

/// P20: the removal of the stale temporary fails (a directory, also for root), so
/// the write fails and the list stays as it was.
#[test]
fn a_failed_superseded_write_leaves_the_list_byte_equal() {
    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    let before = fs::read(&list).expect("the list");
    let mut temporary = list.as_os_str().to_owned();
    temporary.push(".tmp");
    crate::test_files::create_dir(PathBuf::from(temporary)).expect("a directory at the temporary");

    let written = supersede(&mut lock, &name(2));

    assert!(
        matches!(written, Err(RecordAttemptError::Io(_))),
        "{written:?}"
    );
    assert_eq!(fs::read(&list).expect("kept"), before);
    let rewritten = supersede(&mut lock, &name(1));
    assert!(
        matches!(rewritten, Err(RecordAttemptError::Io(_))),
        "{rewritten:?}"
    );
    assert_eq!(fs::read(&list).expect("kept"), before);
}
