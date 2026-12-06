// SPDX-License-Identifier: AGPL-3.0-only
//! The owner-only mode of the key file, of the locators and of the database.

use super::support::{create, key_file, key_file_path, locator, locator_path};
use crate::file_doubles::{FileOverrides, forward_file_system};
use pigeon_platform::key_files::{
    create_new_private, is_owner_only, permission_bits, widen_permission_bits,
};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};
use std::cell::Cell;
use std::io;
use std::path::{Path, PathBuf};

/// The database of a profile in `directory`, under the canonical path of the
/// directory. The store names the key files after the canonical path of the
/// database, and these tests compare what it reports with a path they spell:
/// a temporary directory that is reached through a link (`/var` on macOS) has
/// two spellings.
fn database_in(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().canonicalize().unwrap().join("profile.db")
}

/// The database file of `database`, empty and owner-only, as the store creates it.
fn database_file(database: &Path) {
    drop(create_new_private(database).unwrap());
}

/// ADR 0008 section 2.10: a wider mode is not refused at read; the
/// key file, the locator of its kind and the database are listed once, and
/// only the caller's explicit [`KeyFiles::restrict_to_owner`] after a
/// successful unlock sets them back to 0600.
#[test]
fn a_wider_mode_is_listed_and_restricted_only_on_request() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    database_file(&database);
    for path in [
        key_file_path(&database),
        locator_path(&database, 0x10),
        database.clone(),
    ] {
        if !widen_permission_bits(&path).unwrap() {
            // No permission bits to widen here: the profile ACL protects them.
            return;
        }
    }

    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x10);
    let reported = files.owner_only_modes(0x10);
    let shown: Vec<String> = reported.iter().map(|(file, _)| file.to_string()).collect();
    assert_eq!(
        shown,
        [
            key_file_path(&database).display().to_string(),
            locator_path(&database, 0x10).display().to_string(),
            database.display().to_string(),
        ]
    );
    assert!(
        reported
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(false)),
        "still wide: {reported:?}"
    );
    assert!(
        !is_owner_only(&key_file_path(&database)).unwrap(),
        "still wide"
    );
    assert_eq!(permission_bits(&key_file_path(&database)).unwrap(), 0o644);

    files.restrict_to_owner(0x10).unwrap();

    assert!(
        files
            .owner_only_modes(0x10)
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(true)),
        "not tightened"
    );
    assert!(is_owner_only(&key_file_path(&database)).unwrap());
    assert_eq!(permission_bits(&key_file_path(&database)).unwrap(), 0o600);
    assert!(is_owner_only(&locator_path(&database, 0x10)).unwrap());
    assert_eq!(
        permission_bits(&locator_path(&database, 0x10)).unwrap(),
        0o600
    );
    assert!(is_owner_only(&database).unwrap());
    assert_eq!(permission_bits(&database).unwrap(), 0o600);
}

/// The mode report names the files of a kind with a locator (the key file,
/// then the locator, then the database) and the key file and the database for
/// T2, as shown text: a `ReportedKeyFile` is displayed, not a path to act on.
#[test]
fn the_mode_report_shows_the_key_file_and_the_locator_of_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    database_file(&database);

    let reported = files.owner_only_modes(0x10);
    let shown: Vec<String> = reported.iter().map(|(file, _)| file.to_string()).collect();
    assert_eq!(
        shown,
        [
            key_file_path(&database).display().to_string(),
            locator_path(&database, 0x10).display().to_string(),
            database.display().to_string(),
        ]
    );
    assert!(
        reported
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(true)),
        "{reported:?}"
    );

    let password_only = files.owner_only_modes(0x20);
    let shown: Vec<String> = password_only
        .iter()
        .map(|(file, _)| file.to_string())
        .collect();
    assert_eq!(
        shown,
        [
            key_file_path(&database).display().to_string(),
            database.display().to_string(),
        ]
    );
}

/// A file that is not there is left out of the report and is no error of the
/// setting back: nobody can read it, and the read or the open that follows
/// answers for it.
#[test]
fn a_file_that_is_not_there_is_left_out_and_not_set_back() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();

    let reported = files.owner_only_modes(0x10);
    let shown: Vec<String> = reported.iter().map(|(file, _)| file.to_string()).collect();
    assert_eq!(
        shown,
        [
            key_file_path(&database).display().to_string(),
            locator_path(&database, 0x10).display().to_string(),
        ],
        "the absent database is left out"
    );
    assert!(
        reported
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(true)),
        "{reported:?}"
    );

    assert_eq!(files.restrict_to_owner(0x10), Ok(()));
    assert!(!database.exists(), "nothing was created");
}

/// The real file system except that the check of `refused` answers
/// `Unsupported`, as for a volume that keeps no owner.
struct OnePathRefused {
    refused: PathBuf,
}

impl FileOverrides for OnePathRefused {
    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        if path == self.refused {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the volume keeps no owner",
            ));
        }
        PlatformFiles.is_owner_only(path)
    }
}

forward_file_system!(OnePathRefused);

/// A file the check refuses is reported with its error, never dropped from the
/// report: the caller refuses the unlock on it. The other files are still
/// checked.
#[test]
fn a_file_the_check_refuses_is_reported_with_its_error() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    database_file(&database);
    let refusing = OnePathRefused {
        refused: key_file_path(&database),
    };
    let files = KeyFiles::new(&database, &refusing).unwrap();

    let verdicts: Vec<Result<bool, StoreError>> = files
        .owner_only_modes(0x10)
        .into_iter()
        .map(|(_, owner_only)| owner_only)
        .collect();

    assert_eq!(
        verdicts,
        [
            Err(StoreError::Io(io::ErrorKind::Unsupported)),
            Ok(true),
            Ok(true)
        ]
    );
}

/// The real file system except that tightening `refused` fails; every other
/// path is still tightened, which is what the caller must observe.
struct OnePathUntightenable {
    refused: PathBuf,
    tightened: Cell<usize>,
}

impl FileOverrides for OnePathUntightenable {
    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        if path == self.refused {
            return Err(io::Error::other("the mode cannot be changed"));
        }
        self.tightened.set(self.tightened.get() + 1);
        PlatformFiles.restrict_to_owner(path)
    }
}

forward_file_system!(OnePathUntightenable);

/// A key file that cannot be tightened must not skip
/// the locator of its kind, the database, its journal or the attempt list, and
/// the first error still reaches the caller.
#[test]
fn a_failed_restrict_of_the_key_file_still_tightens_the_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    database_file(&database);
    for path in [
        key_file_path(&database),
        locator_path(&database, 0x10),
        database.clone(),
    ] {
        if !widen_permission_bits(&path).unwrap() {
            // No permission bits to widen here: the profile ACL protects them.
            return;
        }
    }
    let key_file = key_file_path(&database);
    let refusing = OnePathUntightenable {
        refused: key_file.clone(),
        tightened: Cell::new(0),
    };
    let files = KeyFiles::new(&directory.path().join("profile.db"), &refusing).unwrap();

    assert_eq!(
        files.restrict_to_owner(0x10),
        Err(StoreError::Io(io::ErrorKind::Other)),
        "the first error is returned"
    );
    // The locator, the database, the journal and the attempt list (both
    // absent here, so their restriction is a no-op) are each tried after the
    // refused key file.
    assert_eq!(
        refusing.tightened.get(),
        4,
        "the locator, the database, the journal or the attempt list was skipped"
    );
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "the refused path changed"
    );
    assert_eq!(
        permission_bits(&locator_path(&database, 0x10)).unwrap(),
        0o600
    );
    assert_eq!(permission_bits(&database).unwrap(), 0o600);
}

/// The attempt list is judged with the files of every kind: a wide one is
/// reported (after the database) and set back by the restriction, so its wide
/// bits do not stay after an unlock that never rewrites it; an absent one is
/// left out.
#[test]
fn a_wide_attempt_list_is_reported_and_restricted_with_the_files_of_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x20), None).unwrap();
    database_file(&database);
    let attempts = PathBuf::from(format!("{}.t1-attempts", database.display()));
    let without: Vec<String> = files
        .owner_only_modes(0x20)
        .iter()
        .map(|(file, _)| file.to_string())
        .collect();
    assert!(
        !without.contains(&attempts.display().to_string()),
        "control: an absent attempt list is left out"
    );
    drop(create_new_private(&attempts).unwrap());
    if !widen_permission_bits(&attempts).unwrap() {
        return;
    }

    let reported = files.owner_only_modes(0x20);

    let (last, owner_only) = reported.last().expect("a report");
    assert_eq!(last.to_string(), attempts.display().to_string());
    assert_eq!(owner_only, &Ok(false), "{reported:?}");
    files.restrict_to_owner(0x20).unwrap();
    assert_eq!(permission_bits(&attempts).unwrap(), 0o600);
    assert!(is_owner_only(&attempts).unwrap());
}

/// A rollback journal `SQLite` left beside the database (a crash in a
/// transaction, or a copy restored with wide bits) holds pages of the
/// database: it is reported with the files of the kind and set back by the
/// restriction; an absent one is left out.
#[test]
fn a_wide_journal_is_reported_and_restricted_with_the_files_of_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_in(&directory);
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x20), None).unwrap();
    database_file(&database);
    let journal = PathBuf::from(format!("{}-journal", database.display()));
    let named = |files: &KeyFiles<'_>| {
        files
            .owner_only_modes(0x20)
            .into_iter()
            .find(|(file, _)| file.to_string() == journal.display().to_string())
            .map(|(_, owner_only)| owner_only.ok())
    };
    assert_eq!(
        named(&files),
        None,
        "control: an absent journal is left out"
    );
    drop(create_new_private(&journal).unwrap());
    if !widen_permission_bits(&journal).unwrap() {
        return;
    }

    let reported = named(&files);

    assert_eq!(
        reported,
        Some(Some(false)),
        "the wide journal is reported wide"
    );
    files.restrict_to_owner(0x20).unwrap();
    assert_eq!(permission_bits(&journal).unwrap(), 0o600);
    assert!(is_owner_only(&journal).unwrap());
}
