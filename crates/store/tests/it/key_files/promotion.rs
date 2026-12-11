// SPDX-License-Identifier: AGPL-3.0-only
//! The promotion goes through the port.

use super::support::{create, files_left, key_file, key_file_path, sibling};
use crate::file_doubles::{FileOverrides, forward_file_system};
use pigeon_platform::key_files::StagingPromotion;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};
use std::io;
use std::path::Path;

/// The real file system, except the promotion of the staging database: it
/// fails with `kind` before anything is renamed, or, with `after_the_rename`,
/// renames through the real port first and then fails, as a failed sync of the
/// directory would.
struct FailingPromotion {
    kind: io::ErrorKind,
    after_the_rename: bool,
}

impl FileOverrides for FailingPromotion {
    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        if self.after_the_rename {
            PlatformFiles.promote_staging(promotion)?;
        }
        Err(io::Error::from(self.kind))
    }
}

forward_file_system!(FailingPromotion);

/// A profile of kind T2 at `database` with its key file and a staging
/// database, as an activation leaves them right before the promotion; returns
/// the bytes of the key file.
fn profile_before_the_promotion(database: &Path) -> Vec<u8> {
    create(database, &key_file(0x20), None).unwrap();
    pigeon_test_support::files::write(sibling(database, ".creating"), b"the built database")
        .unwrap();
    std::fs::read(key_file_path(database)).unwrap()
}

/// The promotion of `database` through `files`, under its lock.
fn promote_through(database: &Path, files: &dyn FileSystem) -> Result<(), StoreError> {
    let mut profile_lock = ProfileLock::acquire(database).unwrap();
    KeyFiles::new(database, files)
        .unwrap()
        .promote_staging(&mut profile_lock)
}

/// Case 11 (the store renames past the port): the error of the port
/// is the error of the promotion, and nothing moves.
#[test]
fn a_failure_at_the_promotion_port_is_the_error_of_the_promotion_and_moves_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_before_the_promotion(&database);
    let failing = FailingPromotion {
        kind: io::ErrorKind::PermissionDenied,
        after_the_rename: false,
    };

    let result = promote_through(&database, &failing);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::PermissionDenied)));
    assert_eq!(files_left(&database), [".creating", ".lock", ".rootkey"]);
}

/// Case 14: a database that appears at the rename (`CreateOnly` on
/// Windows reports `AlreadyExists`) is a database file, as one found before.
#[test]
fn a_destination_that_appears_at_the_promotion_is_a_database_file_error() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_before_the_promotion(&database);
    let failing = FailingPromotion {
        kind: io::ErrorKind::AlreadyExists,
        after_the_rename: false,
    };

    let result = promote_through(&database, &failing);

    assert_eq!(result, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(files_left(&database), [".creating", ".lock", ".rootkey"]);
}

/// Case 15: a sync that fails after the rename is an error, the
/// database is at its path, and the cleanup of an incomplete creation then
/// refuses to remove the key file that opens it.
#[test]
fn a_directory_sync_that_fails_after_the_rename_keeps_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let key_file_bytes = profile_before_the_promotion(&database);
    let failing = FailingPromotion {
        kind: io::ErrorKind::InvalidInput,
        after_the_rename: true,
    };

    let result = promote_through(&database, &failing);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::InvalidInput)));
    assert_eq!(std::fs::read(&database).unwrap(), b"the built database");
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    assert_eq!(
        KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::StorageMissingOrPresent)
    );
    assert_eq!(
        std::fs::read(key_file_path(&database)).unwrap(),
        key_file_bytes
    );
    assert_eq!(files_left(&database), ["", ".lock", ".rootkey"]);
}
