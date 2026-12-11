// SPDX-License-Identifier: AGPL-3.0-only
//! An open refuses a file whose rows do not sum to its head, whose rows are
//! not in name order, and a file without its tables or its head (ADR 0002
//! section 2.12). A raw SQL statement on the keyed connection (the planting
//! hooks of `pigeon-sqlcipher`) stands in for pages put back from an older
//! copy of the file: it changes rows or the head without the keys. The trees
//! put back page by page are tests of the backend's scan (`pigeon-sqlcipher`).

use std::path::{Path, PathBuf};

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::local_protection::record_tag::{RecordKeys, RecordSetSum};
use pigeon_sqlcipher::TestValue;

use super::super::Database;
use super::super::backend::{RawHead, SetScan, TAG_LEN};
use super::{check_set, follows};
use crate::error::StoreError;
use crate::test_fixture::real_keys;

/// `(seq, tag, value)` of a stored row, as the planting hooks read it.
type RawRow = Vec<TestValue>;

struct Profile {
    directory: tempfile::TempDir,
    path: PathBuf,
    key: DatabaseKey,
}

fn profile() -> Profile {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys("record set unit test password");
    let database = Database::create(&path, &key).expect("create");
    database.put("first", b"one").expect("put");
    database.put("second", b"two").expect("put");
    Profile {
        directory,
        path,
        key,
    }
}

impl Profile {
    fn open(&self) -> Result<Database, StoreError> {
        Database::open(&self.path, &self.key)
    }

    /// Runs `statements` in order on the keyed connection of the file and
    /// closes it.
    fn raw(&self, statements: &[&str]) {
        let database = self.open().expect("open");
        for statement in statements {
            database
                .sqlcipher()
                .execute_for_a_test(statement, &[])
                .expect("raw statement");
        }
    }
}

fn raw_row(database: &Database, name: &str) -> RawRow {
    let mut rows = database
        .sqlcipher()
        .query_for_a_test(
            "SELECT seq, tag, value FROM records WHERE name = ?1",
            &[TestValue::Text(name.to_owned())],
        )
        .expect("row");
    assert_eq!(rows.len(), 1, "{name}");
    rows.remove(0)
}

/// Puts `row` back under `name`, as a page of an older copy would.
fn put_back(database: &Database, name: &str, row: &RawRow) {
    let mut values = vec![TestValue::Text(name.to_owned())];
    values.extend_from_slice(row);
    database
        .sqlcipher()
        .execute_for_a_test(
            "UPDATE records SET seq = ?2, tag = ?3, value = ?4 WHERE name = ?1",
            &values,
        )
        .expect("put back");
}

fn refused(result: Result<Database, StoreError>) -> Option<StoreError> {
    result.err()
}

#[test]
fn a_file_whose_rows_sum_to_its_head_opens() {
    let profile = profile();
    let database = profile.open().expect("open");
    assert_eq!(
        database
            .get("first")
            .expect("get")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"one".as_slice())
    );
}

#[test]
fn an_empty_file_is_refused() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path: &Path = &directory.path().join("empty.db");
    drop(pigeon_platform::key_files::create_new_private(path).expect("the empty file"));
    let (_, key, _) = real_keys("record set unit test password");
    assert_eq!(
        refused(Database::open(path, &key)),
        Some(StoreError::RecordSetAuthentication)
    );
}

/// A missing table, a missing head row, a changed sum, a negative counter and
/// a sum of 31 bytes each fail the open.
#[test]
fn a_file_without_its_head_or_with_another_head_is_refused() {
    const UNCHECKED: &str = "PRAGMA ignore_check_constraints = ON";
    for (label, statements) in [
        ("no head table", &["DROP TABLE record_set"][..]),
        ("no records table", &["DROP TABLE records"]),
        ("no head row", &["DELETE FROM record_set"]),
        (
            "a changed sum",
            &["UPDATE record_set SET sum = zeroblob(32) WHERE slot = 0"],
        ),
        (
            "a negative counter",
            &[UNCHECKED, "UPDATE record_set SET writes = -1"],
        ),
        (
            "a sum of 31 bytes",
            &[UNCHECKED, "UPDATE record_set SET sum = substr(sum, 1, 31)"],
        ),
    ] {
        let profile = profile();
        profile.raw(statements);
        assert_eq!(
            refused(profile.open()),
            Some(StoreError::RecordSetAuthentication),
            "{label}"
        );
    }
}

/// A row removed, a row added from another file with the same key, and a row
/// with a tag of 31 bytes fail the open: the set is not the committed one.
#[test]
fn a_record_set_other_than_the_committed_one_is_refused() {
    let profile = profile();
    profile.raw(&["DELETE FROM records WHERE name = 'second'"]);
    assert_eq!(
        refused(profile.open()),
        Some(StoreError::RecordSetAuthentication),
        "a row removed"
    );

    let profile = self::profile();
    profile.raw(&[
        "PRAGMA ignore_check_constraints = ON",
        "UPDATE records SET tag = substr(tag, 1, 31) WHERE name = 'first'",
    ]);
    assert_eq!(
        refused(profile.open()),
        Some(StoreError::RecordSetAuthentication),
        "a short tag"
    );

    // A genuine row of another file of the same key: its tag verifies, but
    // it is not in the sum of this file.
    let profile = self::profile();
    let foreign = {
        let donor_path = profile.directory.path().join("donor.db");
        let donor = Database::create(&donor_path, &profile.key).expect("create");
        donor.put("first", b"one").expect("put");
        donor.put("second", b"two").expect("put");
        donor.put("third", b"three").expect("put");
        raw_row(&donor, "third")
    };
    {
        let database = profile.open().expect("open");
        database
            .sqlcipher()
            .execute_for_a_test(
                "INSERT INTO records (name, seq, tag, value) VALUES ('third', ?1, ?2, ?3)",
                &foreign,
            )
            .expect("insert");
        assert_eq!(
            database
                .get("third")
                .expect("the tag verifies")
                .as_deref()
                .map(Vec::as_slice),
            Some(b"three".as_slice())
        );
    }
    assert_eq!(
        refused(profile.open()),
        Some(StoreError::RecordSetAuthentication),
        "a row added"
    );
}

/// An older genuine row put back while the file is open reads as that older
/// whole value (the window of one session), and the file no longer opens
/// after it. The app then writes the value it read back, and the attacker
/// puts the current row back: the sequence number of the app's write keeps
/// the head from matching again, so the file still does not open (a tag
/// without the sequence number would let the two changes cancel out).
#[test]
fn an_older_row_put_back_fails_the_next_open_whatever_the_app_writes_after_it() {
    let profile = profile();
    let database = profile.open().expect("open");
    let older = raw_row(&database, "first");
    database.put("first", b"uno").expect("put");

    put_back(&database, "first", &older);
    assert_eq!(
        database
            .get("first")
            .expect("the older row verifies")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"one".as_slice()),
        "an earlier whole value, never a mixed one"
    );
    drop(database);
    assert_eq!(
        refused(profile.open()),
        Some(StoreError::RecordSetAuthentication),
        "after the put back"
    );

    // The same session again, with the app's write in between.
    let profile = self::profile();
    let database = profile.open().expect("open");
    let older = raw_row(&database, "first");
    database.put("first", b"uno").expect("put");
    let current = raw_row(&database, "first");
    put_back(&database, "first", &older);
    database
        .put("first", b"one")
        .expect("the app writes back what it read");
    put_back(&database, "first", &current);
    drop(database);
    assert_eq!(
        refused(profile.open()),
        Some(StoreError::RecordSetAuthentication),
        "after the app's write and the current row put back"
    );
}

/// The cost of the open check (ADR 0002 section 2.12, checklist "denial of
/// service"): the open of a file of 10 000 rows of 1 KiB, timed, with the size
/// of the file it reads. A measurement printed for the record, run by hand
/// with `--run-ignored only`.
#[test]
#[ignore = "measurement of the open time, run by hand"]
fn measure_the_open_of_ten_thousand_rows_of_one_kib() {
    let profile = profile();
    let database = profile.open().expect("open");
    database
        .transaction(|transaction| {
            (0..10_000).try_for_each(|index| {
                transaction
                    .put_if_absent(&format!("row-{index:05}"), &[0x5a; 1024])
                    .map(drop)
            })
        })
        .expect("rows");
    drop(database);
    let started = std::time::Instant::now();
    let opened = profile.open();
    let elapsed = started.elapsed();
    assert!(opened.is_ok());
    let bytes = std::fs::metadata(&profile.path).expect("file size").len();
    println!("open of 10 000 rows of 1 KiB: {elapsed:?}, file of {bytes} bytes");
}

/// The rows of a scan of the names `names`, in that order, with the genuine
/// tags of a value `v` and sequence number 1, and the head of their sum.
fn scan_of(names: &[&str], keys: &RecordKeys) -> SetScan {
    let mut sum = RecordSetSum::EMPTY;
    let rows = names
        .iter()
        .map(|name| {
            let tag = keys.tag(name, 1, b"v").expect("tag");
            keys.add(&mut sum, &tag).expect("add");
            (name.as_bytes().to_vec(), tag.to_bytes())
        })
        .collect();
    SetScan {
        head: RawHead {
            writes: u64::try_from(names.len()).expect("small"),
            sum: sum.to_bytes(),
        },
        rows,
    }
}

/// The record-set check of a scan whose rows are out of name order, as the
/// backend lists a tree whose leaves swapped places (`pigeon-sqlcipher`, the
/// page tests of the scan): the same rows sum to the head, so the sum alone
/// accepts them, and the name order refuses them.
#[test]
fn a_scan_whose_rows_sum_to_the_head_out_of_name_order_is_refused() {
    let (_, key, _) = real_keys("record set order unit test password");
    let keys = key.record_keys().expect("record keys");
    assert_eq!(check_set(&scan_of(&["a", "b", "c"], &keys), &keys), Ok(()));
    assert_eq!(
        check_set(&scan_of(&["b", "a", "c"], &keys), &keys),
        Err(StoreError::RecordSetAuthentication)
    );
    assert_eq!(
        check_set(&scan_of(&["a", "b", "b"], &keys), &keys),
        Err(StoreError::RecordSetAuthentication),
        "a name twice"
    );
}

/// A scan whose sum or one of whose tags is of another key fails the check.
#[test]
fn a_scan_whose_tags_do_not_sum_to_the_head_is_refused() {
    let (_, key, _) = real_keys("record set sum unit test password");
    let keys = key.record_keys().expect("record keys");
    let mut scan = scan_of(&["a", "b"], &keys);
    scan.head.sum[0] ^= 1;
    assert_eq!(
        check_set(&scan, &keys),
        Err(StoreError::RecordSetAuthentication)
    );
    let mut scan = scan_of(&["a", "b"], &keys);
    scan.rows.pop();
    assert_eq!(
        check_set(&scan, &keys),
        Err(StoreError::RecordSetAuthentication)
    );
    assert_eq!(TAG_LEN, RecordSetSum::LEN);
}

/// A name follows the one before it only when it is strictly greater in byte
/// order: an equal name, a smaller one and a longer name before its own
/// prefix do not follow; the first name follows nothing.
#[test]
fn a_name_follows_only_a_strictly_smaller_name() {
    assert!(follows(b"a", None));
    assert!(follows(b"b", Some(b"a")));
    assert!(follows(b"ab", Some(b"a")));
    assert!(!follows(b"a", Some(b"a")), "an equal name");
    assert!(!follows(b"a", Some(b"b")), "a smaller name");
    assert!(
        !follows(b"a", Some(b"ab")),
        "a prefix after the longer name"
    );
}
