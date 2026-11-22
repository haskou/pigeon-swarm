// SPDX-License-Identifier: AGPL-3.0-only
//! The attempt list on real files under a real profile lock (holder SL-HOLD-PS967
//! note 5/6, cases P1 to P10; P3 as amended by note 7/6 item 4).

use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::key_files::{SiblingFile, create_new_atomically, remove, write_atomically};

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

fn prepared(byte: u8) -> PreparedLocator {
    PreparedLocator::for_tests(name(byte))
}

fn record(lock: &mut ProfileLock, byte: u8) -> Result<(), RecordAttemptError> {
    record_attempt(
        lock.sibling_target(SiblingFile::AttemptList),
        prepared(byte),
    )
    .map(drop)
}

fn retire(lock: &mut ProfileLock, names: &[KeyLocator]) -> std::io::Result<()> {
    retire_attempts(lock.sibling_target(SiblingFile::AttemptList), names)
}

fn names_in(path: &Path) -> Vec<Vec<u8>> {
    let bytes = fs::read(path).expect("the list");
    AttemptList::decode(&bytes)
        .expect("a canonical list")
        .entries()
        .iter()
        .map(|entry| entry.name().bytes().to_vec())
        .collect()
}

/// One `(origin, name)` pair for [`encoded`].
fn e(origin: u8, name: &[u8]) -> (u8, Vec<u8>) {
    (origin, name.to_vec())
}

/// `version ‖ count ‖ entries` of `(origin, name)` pairs.
fn encoded(version: u8, count: u8, entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = vec![version, count];
    for (origin, name) in entries {
        bytes.push(*origin);
        bytes.extend_from_slice(&u16::try_from(name.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(name);
    }
    bytes
}

/// P1, mutant m5.
#[test]
fn the_attempt_list_has_one_encoding_and_a_size_bound() {
    let long = vec![7_u8; MAX_NAME_LEN];
    let valid = [
        encoded(1, 1, &[e(1, b"a")]),
        encoded(1, 2, &[e(1, b"a"), e(2, b"b")]),
        encoded(1, 1, &[e(2, &long)]),
        encoded(1, 8, &(1..=8).map(|byte| e(1, &[byte])).collect::<Vec<_>>()),
    ];
    for bytes in valid {
        let list = AttemptList::decode(&bytes).expect("canonical");
        assert_eq!(list.encode(), bytes, "a valid form round-trips byte-equal");
    }
    let mut trailing = encoded(1, 1, &[e(1, b"a")]);
    trailing.push(0);
    let mut truncated = encoded(1, 1, &[e(1, b"abc")]);
    truncated.pop();
    let too_long = vec![7_u8; MAX_NAME_LEN + 1];
    let nine_entries: Vec<(u8, Vec<u8>)> = (1..=9).map(|byte| e(1, &[byte])).collect();
    let refused = [
        Vec::new(),
        vec![1],
        encoded(0, 1, &[e(1, b"a")]),
        encoded(2, 1, &[e(1, b"a")]),
        encoded(1, 0, &[]),
        encoded(1, 9, &nine_entries),
        encoded(1, 1, &[e(0, b"a")]),
        encoded(1, 1, &[e(3, b"a")]),
        encoded(1, 1, &[e(1, b"")]),
        encoded(1, 1, &[e(1, &too_long)]),
        encoded(1, 2, &[e(1, b"a")]),
        truncated,
        trailing,
        encoded(1, 2, &[e(1, b"a"), e(2, b"a")]),
    ];
    for bytes in refused {
        assert!(AttemptList::decode(&bytes).is_err(), "{bytes:?}");
    }
}

/// P2.
#[test]
fn a_list_file_above_the_bound_is_refused_before_parsing() {
    let (_directory, mut lock, list) = locked_profile();
    let oversized = vec![1_u8; ATTEMPT_LIST_MAX_LEN + 1];
    crate::test_files::write(&list, &oversized).expect("plant");

    assert_eq!(record(&mut lock, 1), Err(RecordAttemptError::Malformed));
    assert_eq!(
        read_bounded(&list, ATTEMPT_LIST_MAX_LEN)
            .err()
            .map(|error| matches!(error, ReadError::TooLarge)),
        Some(true)
    );
    assert_eq!(fs::read(&list).expect("kept"), oversized);
}

/// P3 (note 7/6 item 4), mutant m1: the removal of the stale temporary fails (a
/// directory, also for root), so the write fails and no attempt is minted.
#[test]
fn a_failed_list_write_mints_no_attempt() {
    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1).expect("first");
    let before = fs::read(&list).expect("the list");
    let mut temporary = list.as_os_str().to_owned();
    temporary.push(".tmp");
    crate::test_files::create_dir(PathBuf::from(temporary)).expect("a directory at the temporary");

    let recorded = record_attempt(lock.sibling_target(SiblingFile::AttemptList), prepared(2));

    assert!(
        matches!(recorded, Err(RecordAttemptError::Io(_))),
        "{recorded:?}"
    );
    assert_eq!(fs::read(&list).expect("kept"), before);
}

/// P4, mutant m3.
#[test]
fn a_second_attempt_keeps_the_first_entry() {
    let (_directory, mut lock, list) = locked_profile();
    let first =
        record_attempt(lock.sibling_target(SiblingFile::AttemptList), prepared(1)).expect("first");
    assert_eq!(
        first.locator().bytes(),
        name(1).bytes(),
        "the token owns the recorded name"
    );
    drop(first);
    record(&mut lock, 2).expect("second");

    assert_eq!(names_in(&list), [name(1).bytes(), name(2).bytes()]);
    assert!(
        AttemptList::decode(&fs::read(&list).expect("list"))
            .expect("canonical")
            .entries()
            .iter()
            .all(|entry| entry.origin() == AttemptOrigin::Attempt)
    );
}

/// P5, mutant m4.
#[test]
fn a_full_attempt_list_refuses_a_new_attempt() {
    let (_directory, mut lock, list) = locked_profile();
    for byte in 1..=8 {
        record(&mut lock, byte).expect("below the cap");
    }
    let full = fs::read(&list).expect("the list");

    assert_eq!(record(&mut lock, 9), Err(RecordAttemptError::Full));
    assert_eq!(fs::read(&list).expect("kept"), full);
    assert_eq!(record(&mut lock, 3), Err(RecordAttemptError::Duplicate));
}

/// Review SL-PS967 item 3, mutant sl3: a prepared name of 0 or of more than 4096
/// bytes is refused before the write, whether the list is absent or holds an
/// entry, and the file stays as it was.
#[test]
fn a_prepared_name_outside_the_length_bound_is_refused_with_nothing_written() {
    let (_directory, mut lock, list) = locked_profile();
    let out_of_bound = || [Vec::new(), vec![7_u8; MAX_NAME_LEN + 1]];
    for bytes in out_of_bound() {
        let recorded = record_attempt(
            lock.sibling_target(SiblingFile::AttemptList),
            PreparedLocator::for_tests(KeyLocator::new(bytes)),
        );
        assert!(matches!(recorded, Err(RecordAttemptError::Malformed)));
        assert!(!list.exists(), "an absent list stays absent");
    }
    record(&mut lock, 1).expect("a name inside the bound");
    let before = fs::read(&list).expect("the list");
    for bytes in out_of_bound() {
        let recorded = record_attempt(
            lock.sibling_target(SiblingFile::AttemptList),
            PreparedLocator::for_tests(KeyLocator::new(bytes)),
        );
        assert!(matches!(recorded, Err(RecordAttemptError::Malformed)));
        assert_eq!(fs::read(&list).expect("kept"), before);
    }
}

/// P6, mutant m6.
#[test]
fn a_malformed_attempt_list_is_refused_and_kept_byte_for_byte() {
    let (_directory, mut lock, list) = locked_profile();
    let malformed = encoded(1, 2, &[e(1, b"a"), e(1, b"a")]);
    crate::test_files::write(&list, &malformed).expect("plant");

    assert_eq!(record(&mut lock, 1), Err(RecordAttemptError::Malformed));
    assert_eq!(fs::read(&list).expect("kept"), malformed);
    let retired = retire(&mut lock, &[KeyLocator::new(b"a".to_vec())]);
    assert_eq!(
        retired.expect_err("refused").kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&list).expect("kept"), malformed);
}

/// P7, mutant m7.
#[test]
fn the_raw_mutators_refuse_the_attempt_list_target() {
    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1).expect("record");
    let before = fs::read(&list).expect("the list");

    let refusals = [
        write_atomically(lock.sibling_target(SiblingFile::AttemptList), b"x"),
        create_new_atomically(lock.sibling_target(SiblingFile::AttemptList), b"x"),
        remove(lock.sibling_target(SiblingFile::AttemptList)),
    ];

    for refusal in refusals {
        assert_eq!(
            refusal.expect_err("refused").kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(fs::read(&list).expect("kept"), before);
}

/// P8.
#[test]
fn record_attempt_refuses_a_target_of_another_role() {
    let (directory, mut lock, _list) = locked_profile();
    let before = fs::read_dir(directory.path()).expect("list").count();

    for other in [
        SiblingFile::KeyFile,
        SiblingFile::Locator(0x10),
        SiblingFile::Staging,
    ] {
        let recorded = record_attempt(lock.sibling_target(other), prepared(1));
        assert!(matches!(recorded, Err(RecordAttemptError::WrongTarget)));
        let retired = retire_attempts(lock.sibling_target(other), &[name(1)]);
        assert_eq!(
            retired.expect_err("refused").kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    let recorded = record_attempt(lock.database_target(), prepared(1));
    assert!(matches!(recorded, Err(RecordAttemptError::WrongTarget)));
    let after = fs::read_dir(directory.path()).expect("list").count();
    assert_eq!(after, before, "no file appears");
}

/// P9: the last entry takes the file and its temporaries with it; an absent list
/// and a name that is not listed change nothing.
#[test]
fn retiring_the_last_entry_removes_the_file() {
    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1).expect("one");
    record(&mut lock, 2).expect("two");
    let before = fs::read(&list).expect("the list");
    retire(&mut lock, &[name(9)]).expect("not listed");
    assert_eq!(fs::read(&list).expect("unchanged"), before);

    retire(&mut lock, &[name(1)]).expect("one goes");
    assert_eq!(names_in(&list), [name(2).bytes()]);
    let mut temporary = list.as_os_str().to_owned();
    temporary.push(".tmp-3");
    let temporary = PathBuf::from(temporary);
    crate::test_files::write(&temporary, b"left by a crash").expect("plant");

    retire(&mut lock, &[name(2)]).expect("the last goes");

    assert!(!list.exists());
    assert!(!temporary.exists());
    retire(&mut lock, &[]).expect("an absent list is a sweep");
}

/// P10.
#[cfg(unix)]
#[test]
fn the_attempt_list_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1).expect("record");

    let mode = fs::metadata(&list).expect("metadata").permissions().mode();

    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn the_debug_form_of_an_attempt_shows_no_lock_and_no_name() {
    let (directory, mut lock, _list) = locked_profile();
    let attempt =
        RecordedAttempt::for_tests(&mut lock, KeyLocator::new(b"secretless-name".to_vec()));

    let shown = format!("{attempt:?}");

    assert!(!shown.contains("secretless-name"), "{shown}");
    assert!(!shown.contains("profile.db"), "{shown}");
    assert!(
        !shown.contains(&*directory.path().to_string_lossy()),
        "{shown}"
    );
}
