// SPDX-License-Identifier: AGPL-3.0-only
//! The open check refuses a b-tree that is not a search tree (ADR 0002
//! section 2.12, rule 3): the sum checks which rows a file holds, the name
//! order checks where they sit.
//!
//! `SQLCipher` refuses a page moved to another page number (its HMAC covers
//! the page number), so a keyed file cannot show the swap here; an attacker
//! gets the same tree from genuine pages, by putting back the interior page of
//! an older copy over current leaves that hold the same rows in another
//! layout. The test builds that tree on a plain `SQLite` file instead: the rows
//! are written through [`Rows`] on a keyed profile, so their tags and the head
//! are genuine, and copied with the head into a plain file of the same schema;
//! then two sibling leaf pages of `records` swap places byte for byte.
//! [`Rows`] itself refuses a connection without a key (`cipher_status` is `0`
//! there), so the lookup without the check runs its statement, [`READ`].

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;

use pigeon_crypto::local_protection::record_tag::{RecordKeys, RecordSetSum, RecordTag};
use pigeon_platform::key_files::create_new_private;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

use super::super::Database;
use super::super::sqlcipher::{
    READ, SCAN, SCHEMA, open_connection, read_head, scan_rows, scan_snapshot,
};
use super::{check_set, follows};
use crate::error::StoreError;
use crate::test_fixture::real_keys;

/// Rows of the fixture: enough for a root interior page over several leaves
/// of 4096 bytes.
const ROWS: usize = 60;
/// The length of a value: about 16 rows per leaf page.
const VALUE_LENGTH: usize = 200;
/// The page type byte of an interior page of an index b-tree (the b-tree of a
/// `WITHOUT ROWID` table), `SQLite` file format section 1.6.
const INTERIOR_INDEX_PAGE: u8 = 0x02;
/// The page type byte of a leaf page of an index b-tree.
const LEAF_INDEX_PAGE: u8 = 0x0a;

fn name(index: usize) -> String {
    format!("row-{index:02}")
}

/// The open check on a plain connection: the scan of the `SQLCipher` backend
/// (`quick_check`, then the head and the rows in one snapshot), then
/// [`check_set`].
pub(super) fn verify(connection: &Connection, keys: &RecordKeys) -> Result<(), StoreError> {
    check_set(&scan_snapshot(connection)?, keys)
}

/// The row half of the open check on a plain connection, without
/// `quick_check`.
pub(super) fn check_rows(connection: &Connection, keys: &RecordKeys) -> Result<(), StoreError> {
    check_set(&scan_rows(connection)?, keys)
}

/// A plain `SQLite` copy of a keyed profile whose rows were written through
/// [`Rows`], with the record keys of that profile.
struct PlainCopy {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
    keys: RecordKeys,
}

fn plain_copy() -> PlainCopy {
    let directory = tempfile::tempdir().expect("tempdir");
    let (_, key, _) = real_keys("record set order unit test password");
    let profile = Database::create(&directory.path().join("profile.db"), &key).expect("create");
    profile
        .transaction(|transaction| {
            (0..ROWS).try_for_each(|index| {
                transaction
                    .put_if_absent(&name(index), &[0x5a; VALUE_LENGTH])
                    .map(drop)
            })
        })
        .expect("rows");

    let path = directory.path().join("plain.db");
    drop(create_new_private(&path).expect("the empty file"));
    let plain = open_plain(&path);
    plain.execute_batch(SCHEMA).expect("schema");
    let (writes, sum): (i64, Vec<u8>) = profile
        .connection()
        .query_row(
            "SELECT writes, sum FROM record_set WHERE slot = 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("head");
    plain
        .execute(
            "UPDATE record_set SET writes = ?1, sum = ?2 WHERE slot = 0",
            params![writes, sum],
        )
        .expect("copy the head");
    let mut statement = profile
        .connection()
        .prepare("SELECT name, seq, tag, value FROM records ORDER BY name")
        .expect("prepare");
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .expect("rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows");
    plain.execute_batch("BEGIN").expect("begin");
    for (name, sequence, tag, value) in &rows {
        plain
            .execute(
                "INSERT INTO records (name, seq, tag, value) VALUES (?1, ?2, ?3, ?4)",
                params![name, sequence, tag, value],
            )
            .expect("copy a row");
    }
    plain.execute_batch("COMMIT").expect("commit");
    PlainCopy {
        _directory: directory,
        path,
        keys: key.record_keys().expect("record keys"),
    }
}

/// The plain file at `path`, through the store's own opener (no key).
pub(super) fn open_plain(path: &Path) -> Connection {
    open_connection(path, OpenFlags::SQLITE_OPEN_READ_WRITE).expect("plain connection")
}

/// The `(name, tag)` pairs of every row, as a set: the scan order does not
/// matter here.
fn row_set(connection: &Connection) -> BTreeSet<(String, Vec<u8>)> {
    let mut statement = connection
        .prepare("SELECT name, tag FROM records")
        .expect("prepare");
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows")
}

/// Whether the tags of the rows sum to the head: the sum half of the open
/// check alone, computed here without [`verify`].
fn sum_matches_head(connection: &Connection, keys: &RecordKeys) -> bool {
    let head = read_head(connection).expect("head");
    let mut sum = RecordSetSum::EMPTY;
    for (_, tag) in row_set(connection) {
        let tag = RecordTag::from_bytes(&tag).expect("a tag of 32 bytes");
        keys.add(&mut sum, &tag).expect("add");
    }
    sum.ct_eq(&RecordSetSum::from_bytes(&head.sum).expect("a sum of 32 bytes"))
}

/// The `seq` of the row `name` as a get finds it: the statement of every row
/// read, [`READ`], without the tag check that needs a keyed connection.
pub(super) fn lookup(connection: &Connection, name: &str) -> Option<i64> {
    connection
        .query_row(READ, [name], |row| row.get(0))
        .optional()
        .expect("the lookup")
}

/// The left child of the first cell of the root of `records` and its next
/// sibling (the left child of the second cell, or the right-most child), as
/// page numbers.
fn two_sibling_leaves(bytes: &[u8], page_size: usize, root: usize) -> (usize, usize) {
    let page = &bytes[(root - 1) * page_size..root * page_size];
    assert_eq!(page[0], INTERIOR_INDEX_PAGE, "the root is an interior page");
    let cells = usize::from(u16::from_be_bytes([page[3], page[4]]));
    let left_child = |cell: usize| {
        let pointer = usize::from(u16::from_be_bytes([
            page[12 + 2 * cell],
            page[13 + 2 * cell],
        ]));
        page_number(&page[pointer..pointer + 4])
    };
    let second = if cells >= 2 {
        left_child(1)
    } else {
        page_number(&page[8..12])
    };
    (left_child(0), second)
}

fn page_number(bytes: &[u8]) -> usize {
    usize::try_from(u32::from_be_bytes(bytes.try_into().expect("4 bytes"))).expect("usize")
}

/// The file at `path` with its leaf pages `first` and `second` swapped byte
/// for byte, written to the new file `swapped`.
fn write_swapped(path: &Path, swapped: &Path, page_size: usize, first: usize, second: usize) {
    let mut bytes = std::fs::read(path).expect("read the file");
    for page in [first, second] {
        assert_eq!(
            bytes[(page - 1) * page_size],
            LEAF_INDEX_PAGE,
            "page {page} is a leaf"
        );
    }
    let (low, high) = (first.min(second), first.max(second));
    let (head, tail) = bytes.split_at_mut((high - 1) * page_size);
    head[(low - 1) * page_size..low * page_size].swap_with_slice(&mut tail[..page_size]);
    create_new_private(swapped)
        .and_then(|file| file.into_file().write_all(&bytes))
        .expect("write the swapped file");
}

/// The swapped tree holds the same rows with the same tags, and its sum still
/// matches the head, so a check of the sum alone accepts it; a lookup of the
/// first name finds no row although the scan lists it. The row checks refuse
/// it by the name order alone (the open check refuses it too), and the open
/// check accepts the same rows before the swap.
#[test]
fn a_tree_whose_sibling_leaves_swapped_places_is_refused_by_the_name_order() {
    let copy = plain_copy();
    let (page_size, root, before) = {
        let plain = open_plain(&copy.path);
        assert_eq!(verify(&plain, &copy.keys), Ok(()), "the copy as written");
        assert_eq!(
            lookup(&plain, &name(0)),
            Some(2),
            "the lookup before the swap (the format record is write 1)"
        );
        let page_size: i64 = plain
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .expect("page size");
        let root: i64 = plain
            .query_row(
                "SELECT rootpage FROM sqlite_schema WHERE type = 'table' AND name = 'records'",
                [],
                |row| row.get(0),
            )
            .expect("root page");
        (
            usize::try_from(page_size).expect("page size"),
            usize::try_from(root).expect("root page"),
            row_set(&plain),
        )
    };
    let bytes = std::fs::read(&copy.path).expect("read the file");
    let (first, second) = two_sibling_leaves(&bytes, page_size, root);
    let swapped = copy.path.with_file_name("swapped.db");
    write_swapped(&copy.path, &swapped, page_size, first, second);

    let plain = open_plain(&swapped);
    assert_eq!(row_set(&plain), before, "the same rows and tags");
    assert!(
        sum_matches_head(&plain, &copy.keys),
        "the sum alone accepts the swapped tree"
    );
    assert!(before.iter().any(|(listed, _)| *listed == name(0)));
    assert_eq!(
        lookup(&plain, &name(0)),
        None,
        "the lookup of a listed name finds no row"
    );
    assert_eq!(
        check_rows(&plain, &copy.keys),
        Err(StoreError::RecordSetAuthentication),
        "the row checks refuse the tree by the name order alone"
    );
    assert_eq!(
        verify(&plain, &copy.keys),
        Err(StoreError::RecordSetAuthentication),
        "the open check refuses the tree"
    );
}

/// The scan of the open check reads the b-tree in its own order: its query
/// plan has no sort step, which would hide a tree out of order.
#[test]
fn the_scan_of_the_open_check_walks_the_tree_without_a_sort_step() {
    let copy = plain_copy();
    let plain = open_plain(&copy.path);
    let mut statement = plain
        .prepare(&format!("EXPLAIN QUERY PLAN {SCAN}"))
        .expect("prepare");
    let steps: Vec<String> = statement
        .query_map([], |row| row.get(3))
        .expect("plan")
        .collect::<Result<_, _>>()
        .expect("plan");
    assert!(
        steps.iter().any(|step| step.starts_with("SCAN records")),
        "{steps:?}"
    );
    assert!(
        steps.iter().all(|step| !step.contains("TEMP B-TREE")),
        "{steps:?}"
    );
}

/// The open check runs in a read transaction of its own and ends it: the
/// connection is back in autocommit, holding no lock against other handles.
#[test]
fn the_open_check_ends_its_read_transaction() {
    let copy = plain_copy();
    let plain = open_plain(&copy.path);
    assert_eq!(verify(&plain, &copy.keys), Ok(()));
    assert!(plain.is_autocommit());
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
