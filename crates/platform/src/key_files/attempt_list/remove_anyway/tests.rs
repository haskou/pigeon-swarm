// SPDX-License-Identifier: AGPL-3.0-only
//! The remove-anyway writer on real files under a real profile lock (holder
//! SL-HOLD-PS969 note 2/4 H8, tests W1 to W9 of note 3/4).
//!
//! W5 and W8 are holder tests, written by the security lead before the writer
//! existed (SL-PS1338-T, note "HOLDER API PS-1338"): the owner adds W1 to W4, W6,
//! W7 and W9 and does not edit these two; a test it believes wrong goes to the
//! producer as a card note.

use std::fs;
use std::path::{Path, PathBuf};

use super::{RemoveAnywayError, remove_attempts_anyway};
use crate::key_files::{
    AttemptList, AttemptOrigin, SiblingFile, record_attempt, record_superseded_name,
    retire_attempts,
};
use crate::keystore::{KeyLocator, PreparedLocator};
use crate::profile_lock::ProfileLock;

const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;
const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;
/// A name no test lists.
const UNLISTED: u8 = 9;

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

/// Lists `name(byte)` with origin `0x01`, through the one writer of attempts.
fn record(lock: &mut ProfileLock, byte: u8) {
    drop(
        record_attempt(
            lock.sibling_target(SiblingFile::AttemptList),
            PreparedLocator::for_tests(name(byte)),
        )
        .expect("an attempt"),
    );
}

/// Lists `name(byte)` with origin `0x02`: appended, or rewritten in place.
fn supersede(lock: &mut ProfileLock, byte: u8) {
    record_superseded_name(lock.sibling_target(SiblingFile::AttemptList), &name(byte))
        .expect("a superseded name");
}

fn retire(lock: &mut ProfileLock, bytes: &[u8]) {
    let names: Vec<KeyLocator> = bytes.iter().copied().map(name).collect();
    retire_attempts(lock.sibling_target(SiblingFile::AttemptList), &names).expect("retired");
}

/// The writer under test, called for `name(byte)` of every byte in `bytes`.
fn remove_anyway(lock: &mut ProfileLock, bytes: &[u8]) -> Result<(), RemoveAnywayError> {
    let names: Vec<KeyLocator> = bytes.iter().copied().map(name).collect();
    remove_attempts_anyway(lock.sibling_target(SiblingFile::AttemptList), &names)
}

/// The `(origin, name)` pairs of the list at `list`, in order.
fn entries_of(list: &Path) -> Vec<(AttemptOrigin, Vec<u8>)> {
    AttemptList::decode(&fs::read(list).expect("the list"))
        .expect("a canonical list")
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

fn entry(origin: AttemptOrigin, byte: u8) -> (AttemptOrigin, Vec<u8>) {
    (origin, name(byte).bytes().to_vec())
}

/// The file names in `directory` that are a temporary of an atomic write.
fn temporaries_in(directory: &Path) -> Vec<String> {
    fs::read_dir(directory)
        .expect("listing")
        .map(|file| {
            file.expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|file| file.contains(".tmp"))
        .collect()
}

/// W5 (properties "writer rule 4 or 5 removed", one case per half of the
/// refusal): a call that names a `0x02` entry or an unlisted name beside `0x01`
/// entries is refused as a whole, wherever the odd name stands, and the file stays
/// byte for byte with no temporary left. Rule 4 is judged over every name before
/// rule 5, so a call that holds both answers `Superseded`. The `0x02` entries are
/// one appended and one rewritten in place from `0x01`. The last call drops the
/// `0x01` names alone: the refusals came from the mix, not from the list.
#[test]
fn a_mixed_call_drops_nothing() {
    let (directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    supersede(&mut lock, 3);
    record(&mut lock, 4);
    record(&mut lock, 5);
    supersede(&mut lock, 5);
    let before = fs::read(&list).expect("the list");
    assert_eq!(
        entries_of(&list),
        [
            entry(ATTEMPT, 1),
            entry(ATTEMPT, 2),
            entry(SUPERSEDED, 3),
            entry(ATTEMPT, 4),
            entry(SUPERSEDED, 5),
        ],
        "the list the cases start from"
    );

    let superseded = Err(RemoveAnywayError::Superseded);
    let not_listed = Err(RemoveAnywayError::NotListed);
    let cases: [(&[u8], Result<(), RemoveAnywayError>); 12] = [
        // Rule 4: a `0x02` name first, last or between `0x01` names.
        (&[1, 3], superseded),
        (&[3, 1], superseded),
        (&[1, 3, 2], superseded),
        (&[1, 2, 4, 5], superseded),
        (&[5, 4], superseded),
        // Rule 5: an unlisted name first, last or between `0x01` names.
        (&[1, UNLISTED], not_listed),
        (&[UNLISTED, 1], not_listed),
        (&[1, UNLISTED, 2], not_listed),
        // Rule 4 over every name before rule 5.
        (&[UNLISTED, 3], superseded),
        (&[3, UNLISTED], superseded),
        (&[1, UNLISTED, 5], superseded),
        (&[UNLISTED, 2, 4, 3], superseded),
    ];
    for (names, expected) in cases {
        assert_eq!(remove_anyway(&mut lock, names), expected, "{names:?}");
        assert_eq!(fs::read(&list).expect("kept"), before, "{names:?}");
        assert!(
            temporaries_in(directory.path()).is_empty(),
            "{names:?}: no temporary left"
        );
    }

    remove_anyway(&mut lock, &[1, 2, 4]).expect("the attempt names alone");
    assert_eq!(
        entries_of(&list),
        [entry(SUPERSEDED, 3), entry(SUPERSEDED, 5)]
    );
}

/// W8 (property "the caller's list trusted"): the writer decides on the list it
/// reads itself under the lock, never on what its caller read before. A name the
/// caller saw as `0x01` and that is `0x02` on the disk is refused as superseded; a
/// name retired since, or a list removed since, is refused as unlisted, the file
/// byte-equal or still absent; an entry appended since the caller's read survives
/// the drop of another name.
#[test]
fn the_writer_judges_the_list_on_the_disk() {
    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    record(&mut lock, 3);
    let read_by_the_caller = entries_of(&list);
    assert_eq!(
        read_by_the_caller,
        [entry(ATTEMPT, 1), entry(ATTEMPT, 2), entry(ATTEMPT, 3)]
    );

    supersede(&mut lock, 1);
    let on_disk = fs::read(&list).expect("the list");
    assert_eq!(
        remove_anyway(&mut lock, &[1]),
        Err(RemoveAnywayError::Superseded),
        "turned 0x02 after the caller's read"
    );
    assert_eq!(fs::read(&list).expect("kept"), on_disk);
    assert_eq!(entries_of(&list)[0], entry(SUPERSEDED, 1));

    retire(&mut lock, &[2]);
    let on_disk = fs::read(&list).expect("the list");
    assert_eq!(
        remove_anyway(&mut lock, &[2]),
        Err(RemoveAnywayError::NotListed),
        "retired after the caller's read"
    );
    assert_eq!(fs::read(&list).expect("kept"), on_disk);
    assert_eq!(
        remove_anyway(&mut lock, &[3, 2]),
        Err(RemoveAnywayError::NotListed),
        "one name of the call retired after the caller's read"
    );
    assert_eq!(fs::read(&list).expect("kept"), on_disk);

    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    let read_by_the_caller = entries_of(&list);
    assert_eq!(read_by_the_caller, [entry(ATTEMPT, 1)]);
    retire(&mut lock, &[1]);
    assert!(!list.exists(), "the last entry took the file");
    assert_eq!(
        remove_anyway(&mut lock, &[1]),
        Err(RemoveAnywayError::NotListed),
        "the list removed after the caller's read"
    );
    assert!(!list.exists(), "no list appears");

    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    let read_by_the_caller = entries_of(&list);
    assert_eq!(read_by_the_caller, [entry(ATTEMPT, 1), entry(ATTEMPT, 2)]);
    record(&mut lock, 3);
    remove_anyway(&mut lock, &[1]).expect("a listed attempt name");
    assert_eq!(
        entries_of(&list),
        [entry(ATTEMPT, 2), entry(ATTEMPT, 3)],
        "the entry appended after the caller's read is kept"
    );
}

// The owner's tests W1 to W4, W6, W7 and W9, and the I/O failures.

use crate::key_files::{ATTEMPT_LIST_MAX_LEN, MAX_ATTEMPTS, every_sibling_file};

/// Lists `locator` with origin `0x01`, a name of any length.
fn record_locator(lock: &mut ProfileLock, locator: &KeyLocator) {
    drop(
        record_attempt(
            lock.sibling_target(SiblingFile::AttemptList),
            PreparedLocator::for_tests(locator.clone()),
        )
        .expect("an attempt"),
    );
}

/// The writer under test, called for exactly `names`.
fn remove_locators(lock: &mut ProfileLock, names: &[KeyLocator]) -> Result<(), RemoveAnywayError> {
    remove_attempts_anyway(lock.sibling_target(SiblingFile::AttemptList), names)
}

/// Every file name in `directory`, sorted.
fn files_in(directory: &Path) -> Vec<String> {
    let mut files: Vec<String> = fs::read_dir(directory)
        .expect("listing")
        .map(|file| {
            file.expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    files
}

/// `list` with `suffix` appended to its file name.
fn beside(list: &Path, suffix: &str) -> PathBuf {
    let mut path = list.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

/// W1 (rule 1): a target of every other file of the profile, and of the database,
/// is `WrongTarget`, also for names outside their bounds (rule 1 before rule 2). A
/// directory stands where the list would be, so any read fails: the same call on
/// the list target answers `Io`, and the refusals prove that no I/O came first. No
/// file appears.
#[test]
fn the_remove_anyway_writer_refuses_a_wrong_target_before_any_io() {
    let (directory, mut lock, list) = locked_profile();
    crate::test_files::create_dir(&list).expect("a directory where the list would be");
    let before = files_in(directory.path());

    let others = every_sibling_file()
        .into_iter()
        .filter(|file| *file != SiblingFile::AttemptList);
    for other in others {
        for names in [vec![name(1)], Vec::new()] {
            assert_eq!(
                remove_attempts_anyway(lock.sibling_target(other), &names),
                Err(RemoveAnywayError::WrongTarget),
                "{other:?}, {} names",
                names.len()
            );
        }
    }
    assert_eq!(
        remove_attempts_anyway(lock.database_target(), &[name(1)]),
        Err(RemoveAnywayError::WrongTarget)
    );
    assert_eq!(files_in(directory.path()), before, "no file appears");
    assert!(
        matches!(
            remove_anyway(&mut lock, &[1]),
            Err(RemoveAnywayError::Io(_))
        ),
        "the list target reads the directory"
    );
}

/// W2 (rule 2): no name, more than [`MAX_ATTEMPTS`] names, a name of 0 or of 4097
/// bytes beside valid ones, and a name given twice (side by side or apart) are
/// `Malformed`. With a directory where the list would be, any read would answer
/// `Io`, so each refusal came before any I/O; on a full list each leaves the file
/// byte for byte. The bounds themselves pass: 8 names, of 1 and of 4096 bytes among
/// them, drop the whole list.
#[test]
fn a_name_list_outside_its_bounds_is_refused_before_any_io() {
    let shortest = KeyLocator::new(vec![0xa1]);
    let longest = KeyLocator::new(vec![0xa2; 4096]);
    let mut full: Vec<KeyLocator> = (1..=6).map(name).collect();
    full.extend([shortest, longest]);
    assert_eq!(full.len(), MAX_ATTEMPTS);
    let nine: Vec<KeyLocator> = full.iter().cloned().chain([name(UNLISTED)]).collect();
    let refused: [(&str, Vec<KeyLocator>); 6] = [
        ("no name", Vec::new()),
        ("nine names", nine),
        ("an empty name", vec![name(1), KeyLocator::new(Vec::new())]),
        (
            "a name of 4097 bytes",
            vec![name(1), KeyLocator::new(vec![0xa3; 4097])],
        ),
        ("a name twice, side by side", vec![name(1), name(1)]),
        ("a name twice, apart", vec![name(1), name(2), name(1)]),
    ];

    let (directory, mut lock, list) = locked_profile();
    crate::test_files::create_dir(&list).expect("a directory where the list would be");
    for (row, names) in &refused {
        assert_eq!(
            remove_locators(&mut lock, names),
            Err(RemoveAnywayError::Malformed),
            "{row}, before any read"
        );
    }
    assert!(list.is_dir(), "the directory stays");
    drop((lock, directory));

    let (directory, mut lock, list) = locked_profile();
    for locator in &full {
        record_locator(&mut lock, locator);
    }
    let before = fs::read(&list).expect("the list");
    for (row, names) in &refused {
        assert_eq!(
            remove_locators(&mut lock, names),
            Err(RemoveAnywayError::Malformed),
            "{row}, on a full list"
        );
        assert_eq!(fs::read(&list).expect("kept"), before, "{row}");
        assert!(temporaries_in(directory.path()).is_empty(), "{row}");
    }
    remove_locators(&mut lock, &full).expect("8 names at both length bounds");
    assert!(!list.exists(), "the whole list went");
}

/// W3 (rule 4 alone): a `0x02` name, appended or rewritten in place from `0x01`,
/// is `Superseded` when it is the only name of the call, so rule 5 would let it
/// go; the file stays byte for byte with no temporary. The `0x01` name of the same
/// list drops.
#[test]
fn the_remove_anyway_writer_refuses_a_superseded_name_and_writes_nothing() {
    let (directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    supersede(&mut lock, 2);
    record(&mut lock, 3);
    supersede(&mut lock, 3);
    let before = fs::read(&list).expect("the list");

    for byte in [2, 3] {
        assert_eq!(
            remove_anyway(&mut lock, &[byte]),
            Err(RemoveAnywayError::Superseded),
            "{byte}"
        );
        assert_eq!(fs::read(&list).expect("kept"), before, "{byte}");
        assert!(temporaries_in(directory.path()).is_empty(), "{byte}");
    }

    remove_anyway(&mut lock, &[1]).expect("the attempt name");
    assert_eq!(
        entries_of(&list),
        [entry(SUPERSEDED, 2), entry(SUPERSEDED, 3)]
    );
}

/// W4 (rule 5 alone): a name the list does not hold is `NotListed` when it is the
/// only name of the call, the file byte for byte with no temporary; with no list at
/// all the answer is the same and no file appears. A listed name of the same list
/// drops.
#[test]
fn the_remove_anyway_writer_refuses_an_unlisted_name_and_writes_nothing() {
    let (directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    let before = fs::read(&list).expect("the list");

    assert_eq!(
        remove_anyway(&mut lock, &[UNLISTED]),
        Err(RemoveAnywayError::NotListed)
    );
    assert_eq!(fs::read(&list).expect("kept"), before);
    assert_eq!(temporaries_in(directory.path()), Vec::<String>::new());

    remove_anyway(&mut lock, &[2]).expect("a listed name");
    assert_eq!(entries_of(&list), [entry(ATTEMPT, 1)]);

    let (directory, mut lock, list) = locked_profile();
    let before = files_in(directory.path());
    assert_eq!(
        remove_anyway(&mut lock, &[1]),
        Err(RemoveAnywayError::NotListed),
        "no list"
    );
    assert!(!list.exists(), "no list appears");
    assert_eq!(files_in(directory.path()), before, "no file appears");
}

/// W6 (rule 6): the named entries go wherever they stand and in whatever order the
/// call names them; every other entry keeps its place and its origin, `0x02`
/// entries (appended and rewritten in place) included, and no temporary is left.
#[test]
fn a_drop_keeps_the_order_and_the_origins_of_the_rest() {
    let (directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    supersede(&mut lock, 2);
    record(&mut lock, 3);
    record(&mut lock, 4);
    record(&mut lock, 5);
    supersede(&mut lock, 5);
    record(&mut lock, 6);

    remove_anyway(&mut lock, &[4, 1]).expect("two attempt names");

    assert_eq!(
        entries_of(&list),
        [
            entry(SUPERSEDED, 2),
            entry(ATTEMPT, 3),
            entry(SUPERSEDED, 5),
            entry(ATTEMPT, 6),
        ]
    );
    assert_eq!(temporaries_in(directory.path()), Vec::<String>::new());

    remove_anyway(&mut lock, &[6]).expect("the last entry of the list");
    assert_eq!(
        entries_of(&list),
        [
            entry(SUPERSEDED, 2),
            entry(ATTEMPT, 3),
            entry(SUPERSEDED, 5)
        ]
    );
}

/// W7 (rule 3): a list that is not the one canonical encoding (count 0, an unknown
/// origin, a byte after the last entry) or that is one byte above the cap is
/// `Malformed`, for a name the canonical part lists, and stays byte for byte with
/// no temporary. The canonical bytes put back drop the name.
#[test]
fn a_malformed_or_oversized_list_stays_byte_for_byte() {
    let (directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    let canonical = fs::read(&list).expect("the list");
    let mut unknown_origin = canonical.clone();
    unknown_origin[2] = 0x03;
    let mut oversized = canonical.clone();
    oversized.resize(ATTEMPT_LIST_MAX_LEN + 1, 0);
    let malformed: [(&str, Vec<u8>); 4] = [
        ("count 0", vec![0x01, 0x00]),
        ("an unknown origin", unknown_origin),
        (
            "a byte after the last entry",
            [canonical.as_slice(), &[0]].concat(),
        ),
        ("one byte above the cap", oversized),
    ];

    for (row, bytes) in malformed {
        crate::test_files::write(&list, &bytes).expect("plant");
        assert_eq!(
            remove_anyway(&mut lock, &[1]),
            Err(RemoveAnywayError::Malformed),
            "{row}"
        );
        assert_eq!(fs::read(&list).expect("kept"), bytes, "{row}");
        assert!(temporaries_in(directory.path()).is_empty(), "{row}");
    }

    crate::test_files::write(&list, &canonical).expect("the canonical list back");
    remove_anyway(&mut lock, &[1]).expect("the listed name");
    assert!(!list.exists());
}

/// W9 (rule 6, the empty list): dropping every entry left removes the file and
/// every temporary beside it, a rewrite and a creation temporary, and writes no
/// list of count 0; a drop that leaves an entry keeps the file.
#[test]
fn dropping_the_last_entries_removes_the_file_and_its_temporaries() {
    let (directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    record(&mut lock, 3);
    remove_anyway(&mut lock, &[3]).expect("one of three");
    assert_eq!(entries_of(&list), [entry(ATTEMPT, 1), entry(ATTEMPT, 2)]);
    let rewrite = beside(&list, ".tmp");
    let creation = beside(&list, ".tmp-3");
    crate::test_files::write(&rewrite, b"left by a crash").expect("plant");
    crate::test_files::write(&creation, b"left by a crash").expect("plant");

    remove_anyway(&mut lock, &[2, 1]).expect("the last entries");

    assert!(!list.exists(), "the file went, no list of count 0 is left");
    assert!(!rewrite.exists() && !creation.exists());
    assert_eq!(temporaries_in(directory.path()), Vec::<String>::new());
}

/// Rules 3 and 6 on a failing file system: a list that cannot be read (a directory
/// at its path) answers `Io`, never `Malformed`; a write that fails (a directory at
/// the temporary, which no sweep and no rewrite can remove) answers `Io` for a
/// rewrite and for the removal of the last entries, and the list stays byte for
/// byte. `Ok` never comes before the write returned.
#[test]
fn a_list_that_cannot_be_read_or_written_answers_io_and_drops_nothing() {
    let (_directory, mut lock, list) = locked_profile();
    crate::test_files::create_dir(&list).expect("a directory where the list would be");
    assert_eq!(
        remove_anyway(&mut lock, &[1]),
        Err(RemoveAnywayError::Io(std::io::ErrorKind::IsADirectory))
    );

    let (_directory, mut lock, list) = locked_profile();
    record(&mut lock, 1);
    record(&mut lock, 2);
    let before = fs::read(&list).expect("the list");
    crate::test_files::create_dir(beside(&list, ".tmp")).expect("a directory at the temporary");
    for bytes in [&[1][..], &[1, 2]] {
        let dropped = remove_anyway(&mut lock, bytes);
        assert!(
            matches!(dropped, Err(RemoveAnywayError::Io(_))),
            "{bytes:?}: {dropped:?}"
        );
        assert_eq!(fs::read(&list).expect("kept"), before, "{bytes:?}");
    }
}
