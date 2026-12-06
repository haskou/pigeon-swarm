// SPDX-License-Identifier: AGPL-3.0-only
//! The owner-only mode of the key file and of the locators.

use super::support::{create, key_file, key_file_path, locator, locator_path};
use crate::file_doubles::{FileOverrides, forward_file_system};
use pigeon_platform::key_files::{is_owner_only, permission_bits, widen_permission_bits};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};
use std::cell::Cell;
use std::io;
use std::path::{Path, PathBuf};

/// ADR 0008 section 2.10: a wider mode is not refused at read; the
/// key file and the locator of its kind are listed once, and only the caller's
/// explicit [`KeyFiles::restrict_to_owner`] after a successful unlock sets
/// them back to 0600.
#[test]
fn a_wider_mode_is_listed_and_restricted_only_on_request() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    for path in [key_file_path(&database), locator_path(&database, 0x10)] {
        if !widen_permission_bits(&path).unwrap() {
            // No permission bits to widen here: the profile ACL protects them.
            return;
        }
    }

    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x10);
    let reported = files.owner_only_modes(0x10);
    assert_eq!(reported.len(), 2);
    assert_eq!(
        reported.first().map(|(file, _)| file.to_string()),
        Some(key_file_path(&database).display().to_string())
    );
    assert_eq!(
        reported.last().map(|(file, _)| file.to_string()),
        Some(locator_path(&database, 0x10).display().to_string())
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
}

/// The mode report names both files of a
/// kind with a locator (the key file, then the locator) and only the key file
/// for T2, as shown text: a `ReportedKeyFile` is displayed, not a path to act
/// on.
#[test]
fn the_mode_report_shows_the_key_file_and_the_locator_of_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();

    let reported = files.owner_only_modes(0x10);
    let shown: Vec<String> = reported.iter().map(|(file, _)| file.to_string()).collect();
    assert_eq!(
        shown,
        [
            key_file_path(&database).display().to_string(),
            locator_path(&database, 0x10).display().to_string(),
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
    assert_eq!(shown, [key_file_path(&database).display().to_string()]);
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
/// the locator of its kind, and the first error still reaches the caller.
#[test]
fn a_failed_restrict_of_the_key_file_still_tightens_the_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    for path in [key_file_path(&database), locator_path(&database, 0x10)] {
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
    assert_eq!(refusing.tightened.get(), 1, "the locator was skipped");
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "the refused path changed"
    );
    assert_eq!(
        permission_bits(&locator_path(&database, 0x10)).unwrap(),
        0o600
    );
}
