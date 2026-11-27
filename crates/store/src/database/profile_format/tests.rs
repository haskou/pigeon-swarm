// SPDX-License-Identifier: AGPL-3.0-only
//! The format record of a profile database, with real `SQLCipher` and a real
//! key of the password chain: written at the creation, required at every open,
//! refused when missing or not the one byte of this build, and out of reach of
//! the generic writers. A raw row change through the private `Rows` stands in
//! for a database made before the record existed or by another build.

use std::path::PathBuf;

use super::{CURRENT_FORMAT, RECORD_NAME};
use crate::database::Database;
use crate::database::record_set::read_head;
use crate::error::{ProfileFormatError, StoreError};
use crate::test_fixture::real_keys;
use pigeon_crypto::local_protection::database_key::DatabaseKey;

struct Profile {
    _directory: tempfile::TempDir,
    path: PathBuf,
    key: DatabaseKey,
}

fn profile() -> Profile {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys("profile format unit test password");
    drop(Database::create(&path, &key).expect("create"));
    Profile {
        _directory: directory,
        path,
        key,
    }
}

impl Profile {
    fn open(&self) -> Result<Database, StoreError> {
        Database::open(&self.path, &self.key)
    }

    /// Replaces the format record through the raw row writer, which keeps the
    /// record set consistent: only the format check can refuse the file.
    fn set_format(&self, value: &[u8]) {
        let database = self.open().expect("open");
        database
            .transaction(|transaction| transaction.rows.put(RECORD_NAME, value))
            .expect("raw put");
    }

    /// Removes the format record through the raw row writer, as a database made
    /// before the record existed has none.
    fn remove_format(&self) {
        let database = self.open().expect("open");
        database
            .transaction(|transaction| transaction.rows.delete(RECORD_NAME))
            .expect("raw delete");
    }

    fn open_error(&self) -> StoreError {
        self.open().err().expect("the open is refused")
    }
}

fn format_error(error: ProfileFormatError) -> StoreError {
    StoreError::ProfileFormat(error)
}

#[test]
fn a_created_profile_holds_the_current_format_byte_and_opens() {
    let profile = profile();
    let database = profile.open().expect("open");
    let stored = database.get(RECORD_NAME).expect("get").expect("record");
    assert_eq!(stored.as_slice(), &[CURRENT_FORMAT]);
}

#[test]
fn the_creation_writes_the_format_record_as_its_first_and_only_write() {
    let profile = profile();
    let database = profile.open().expect("open");
    let head = read_head(&database.connection).expect("head");
    assert_eq!(head.writes, 1);
    let names = database.names_with_prefix("").expect("names");
    assert_eq!(names, [RECORD_NAME]);
}

#[test]
fn an_open_refuses_a_database_without_the_format_record() {
    let profile = profile();
    profile.remove_format();
    assert_eq!(
        profile.open_error(),
        format_error(ProfileFormatError::Missing)
    );
}

#[test]
fn an_open_refuses_another_format_number() {
    for number in [0, CURRENT_FORMAT + 1, u8::MAX] {
        let profile = profile();
        profile.set_format(&[number]);
        assert_eq!(
            profile.open_error(),
            format_error(ProfileFormatError::Unknown),
            "format byte {number}"
        );
    }
}

#[test]
fn an_open_refuses_a_format_record_of_another_length() {
    for value in [
        &[][..],
        &[CURRENT_FORMAT, 0][..],
        &[CURRENT_FORMAT, CURRENT_FORMAT][..],
    ] {
        let profile = profile();
        profile.set_format(value);
        assert_eq!(
            profile.open_error(),
            format_error(ProfileFormatError::Unknown),
            "format value {value:?}"
        );
    }
}

#[test]
fn an_open_never_makes_a_missing_format_record() {
    let profile = profile();
    profile.remove_format();
    let missing = format_error(ProfileFormatError::Missing);
    assert_eq!(profile.open_error(), missing);
    assert_eq!(
        profile.open_error(),
        missing,
        "the first open wrote nothing"
    );
}

#[test]
fn an_open_that_refuses_an_unknown_format_leaves_the_file_as_it_was() {
    let profile = profile();
    profile.set_format(&[CURRENT_FORMAT + 1]);
    let before = std::fs::read(&profile.path).expect("read file");
    assert_eq!(
        profile.open_error(),
        format_error(ProfileFormatError::Unknown)
    );
    assert_eq!(std::fs::read(&profile.path).expect("read file"), before);
}

#[test]
fn the_generic_writers_and_removers_refuse_the_format_name() {
    let profile = profile();
    let database = profile.open().expect("open");
    let refused = format_error(ProfileFormatError::ReservedRecordName);
    assert_eq!(database.put(RECORD_NAME, &[9]).unwrap_err(), refused);
    assert_eq!(
        database.put_if_absent(RECORD_NAME, &[9]).unwrap_err(),
        refused
    );
    assert_eq!(
        database
            .replace_if(RECORD_NAME, &[CURRENT_FORMAT], &[9])
            .unwrap_err(),
        refused
    );
    assert_eq!(database.delete(RECORD_NAME).unwrap_err(), refused);
    let in_transaction: [Result<bool, StoreError>; 4] = [
        database.transaction(|transaction| transaction.put_if_absent(RECORD_NAME, &[9])),
        database.transaction(|transaction| {
            transaction.replace_if(RECORD_NAME, &[CURRENT_FORMAT], &[9])
        }),
        database.transaction(|transaction| transaction.delete(RECORD_NAME)),
        database.transaction(|transaction| transaction.delete_if_present(RECORD_NAME, RECORD_NAME)),
    ];
    for result in in_transaction {
        assert_eq!(result.unwrap_err(), refused);
    }
    let stored = database.get(RECORD_NAME).expect("get").expect("record");
    assert_eq!(stored.as_slice(), &[CURRENT_FORMAT]);
}

#[test]
fn only_the_exact_format_name_is_reserved() {
    let profile = profile();
    let database = profile.open().expect("open");
    for name in [
        "profile.format.x",
        "profile.forma",
        "Profile.format",
        "profile.formats",
    ] {
        database
            .put(name, b"value")
            .expect("a neighbour name is free");
        database.delete(name).expect("and removable");
    }
}
