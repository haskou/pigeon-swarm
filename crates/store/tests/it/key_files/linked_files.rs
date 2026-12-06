// SPDX-License-Identifier: AGPL-3.0-only
//! Every file of a profile the store reads is read by its own name only: a key
//! file, a locator or an attempt list that is a link is refused, never followed
//! (`pigeon_platform::key_files::read_bounded` opens with `O_NOFOLLOW`), so no
//! read reaches a copy on a volume or behind a list nobody judged. A link to
//! nothing is no absence either: it refuses, where it used to read as "no
//! profile".

use super::support::{create, key_file, key_file_path, locator, locator_path, sibling, symlink};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFiles, PlatformFiles};
use std::io;
use std::path::{Path, PathBuf};

/// The answer of a read that met a link.
const REFUSED: StoreError = StoreError::Io(io::ErrorKind::InvalidInput);

/// `<path>.real`, where [`link_in_place`] moves the file.
fn real_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".real");
    PathBuf::from(name)
}

/// Moves the file at `path` to `<path>.real` and puts a link to it at `path`:
/// the same bytes, reached through a link. `false` where the system has no
/// `ln`.
fn link_in_place(path: &Path) -> bool {
    let moved = crate::test_files::command("mv")
        .arg(path)
        .arg(real_of(path))
        .status()
        .unwrap();
    assert!(moved.success(), "mv");
    symlink(real_of(path).to_str().unwrap(), path)
}

/// Undoes [`link_in_place`].
fn put_back(path: &Path) {
    crate::test_files::remove_file(path).unwrap();
    let moved = crate::test_files::command("mv")
        .arg(real_of(path))
        .arg(path)
        .status()
        .unwrap();
    assert!(moved.success(), "mv back");
}

/// The key file and the locator of a T1 profile, each in turn a link to its own
/// bytes: the read for an unlock refuses, and so does the proof of an
/// incomplete creation for the key file. The control reads both first and
/// again after each file is put back.
#[test]
fn a_key_file_or_a_locator_that_is_a_link_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    files.read_for_unlock().expect("control");

    for path in [key_file_path(&database), locator_path(&database, 0x10)] {
        if !link_in_place(&path) {
            return;
        }
        assert_eq!(files.read_for_unlock().err(), Some(REFUSED), "{path:?}");
        put_back(&path);
        files.read_for_unlock().expect("control: put back");
    }

    assert!(link_in_place(&key_file_path(&database)));
    assert_eq!(files.find_incomplete_creation().err(), Some(REFUSED));
}

/// An attempt list that is a link is refused by the record under the lock, and
/// the list behind the link keeps its one entry.
#[test]
fn an_attempt_list_that_is_a_link_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let prepared = |name: &[u8]| PreparedLocator::for_tests(KeyLocator::new(name.to_vec()));
    drop(
        files
            .record_attempt(&mut lock, prepared(b"listed"))
            .expect("control: a record"),
    );
    let list = sibling(&database, ".t1-attempts");
    let before = std::fs::read(&list).unwrap();
    if !link_in_place(&list) {
        return;
    }

    let refused = files.record_attempt(&mut lock, prepared(b"another"));

    assert_eq!(refused.err(), Some(REFUSED));
    assert_eq!(std::fs::read(real_of(&list)).unwrap(), before);
}

/// A link to nothing at the key-file name is no absence: the question whether a
/// profile is there is refused, not answered "no profile".
#[test]
fn a_key_file_name_that_links_to_nothing_is_refused_not_absent() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let missing = directory.path().join("missing");
    if !symlink(missing.to_str().unwrap(), &key_file_path(&database)) {
        return;
    }

    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();

    assert_eq!(files.read_for_unlock().err(), Some(REFUSED));
}
