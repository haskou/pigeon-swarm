// SPDX-License-Identifier: AGPL-3.0-only
//! A `Database::create` whose open fails after the file was made removes that
//! file again, so the creation can be retried (the documented contract of
//! `Database::create`). Real keys and a real `SQLCipher` file.

use super::support::keys::real_keys;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;

/// A directory planted where `SQLite` puts the rollback journal of the new
/// file (`<path>-journal`, `journal_mode` `DELETE`): the schema write of the
/// open cannot create its journal, so the open fails after the file exists.
/// No file is left at the path; once the directory is gone the same creation
/// works and the database stores a record.
#[test]
fn a_create_whose_open_fails_leaves_no_file_and_a_retry_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let journal = directory.path().join("profile.db-journal");
    pigeon_test_support::files::create_dir(&journal).unwrap();
    let (_, key, _) = real_keys();

    let refused = Database::create(&path, &key).err().unwrap();

    assert!(
        matches!(refused, StoreError::BackendFault(Some(_))),
        "{refused:?}"
    );
    assert!(!path.exists(), "the new file is removed again");

    pigeon_test_support::files::remove_dir(&journal).unwrap();
    let database = Database::create(&path, &key).unwrap();
    database.put("record", b"value").unwrap();
    assert_eq!(
        database.get("record").unwrap().unwrap().as_slice(),
        b"value"
    );
}
