// SPDX-License-Identifier: AGPL-3.0-only
//! The scan of the open check on files whose pages were put back (ADR 0002
//! section 2.12, rule 3): it reads the b-tree in its own order, so a tree
//! that is not a search tree shows its rows out of name order, which the
//! record-set check of `pigeon-store` refuses; and `PRAGMA quick_check`
//! refuses a free list that is not the one of the current rows.
//!
//! `SQLCipher` refuses a page moved to another page number (its HMAC covers
//! the page number) and a page put back needs the key, so the attacks run on
//! plain `SQLite` files of the same schema, through the read-write opener: an
//! attacker gets the same trees from genuine pages of older copies. The
//! backend's scan runs on them below the authentication check, which a file
//! without a key does not pass.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use rusqlite::params;

use super::super::*;
use crate::test_hooks::PAGE_SIZE;

/// The page type byte of an interior page of an index b-tree (the b-tree of a
/// `WITHOUT ROWID` table), `SQLite` file format section 1.6.
const INTERIOR_INDEX_PAGE: u8 = 0x02;
/// The page type byte of a leaf page of an index b-tree.
const LEAF_INDEX_PAGE: u8 = 0x0a;
/// The length of a value: about 16 rows per leaf page of 4096 bytes.
const VALUE_LENGTH: usize = 200;
/// Header fields of page 1, `SQLite` file format section 1.3: the page number
/// of the first freelist trunk page and the number of free pages.
const FIRST_TRUNK: usize = 32;
const FREE_PAGES: usize = 36;

/// A plain `SQLite` file with the schema of the store, in its own directory.
struct PlainFile {
    directory: tempfile::TempDir,
    path: PathBuf,
}

impl PlainFile {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("plain.db");
        pigeon_test_support::files::write(&path, []).expect("the empty file");
        open(&path)
            .connection()
            .execute_batch(SCHEMA)
            .expect("schema");
        Self { directory, path }
    }

    /// Writes the rows `names` with the store's own write statement, a tag of
    /// the name's first byte, and counts them in the head, in one transaction.
    fn write(&self, names: &[String], value_byte: u8) {
        let file = open(&self.path);
        let connection = file.connection();
        connection.execute_batch("BEGIN").expect("begin");
        for name in names {
            let tag = [name.as_bytes()[0]; TAG_LEN];
            connection
                .execute(
                    WRITE,
                    params![name, 1, tag.as_slice(), vec![value_byte; VALUE_LENGTH]],
                )
                .expect("a row");
        }
        connection
            .execute(
                "UPDATE record_set SET writes = writes + ?1",
                [i64::try_from(names.len()).expect("small")],
            )
            .expect("the head");
        connection.execute_batch("COMMIT").expect("commit");
    }

    /// Removes the rows `names` in one transaction.
    fn remove(&self, names: &[String]) {
        let file = open(&self.path);
        let connection = file.connection();
        connection.execute_batch("BEGIN").expect("begin");
        for name in names {
            connection
                .execute("DELETE FROM records WHERE name = ?1", [name])
                .expect("a removal");
        }
        connection.execute_batch("COMMIT").expect("commit");
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).expect("read the file")
    }

    /// `bytes` written to the new file `name` beside the plain file.
    fn copy(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.directory.path().join(name);
        pigeon_test_support::files::write(&path, bytes).expect("write the file");
        path
    }
}

/// The plain file at `path`, through the read-write opener (no key).
fn open(path: &Path) -> LimitedConnection {
    LimitedConnection::open_read_write(path)
        .ok()
        .expect("plain connection")
}

fn names(prefix: &str, indexes: Range<usize>) -> Vec<String> {
    indexes
        .map(|index| format!("{prefix}-{index:03}"))
        .collect()
}

/// The head and the rows of a scan.
type Scanned = (RawHead, Vec<(Vec<u8>, [u8; TAG_LEN])>);

/// The open check's scan of the backend, as the head and the rows.
fn scan(connection: &Connection) -> Result<Scanned, BackendError> {
    scan_snapshot(connection)
        .map(|scan| (scan.head, scan.rows))
        .map_err(|failure| failure.0)
}

/// The rows half of the scan alone, without `quick_check`.
fn scan_without_page_check(connection: &Connection) -> Scanned {
    let scan = scan_rows(connection).ok().expect("the rows");
    (scan.head, scan.rows)
}

/// Whether the names of `rows` are in strictly increasing byte order.
fn in_name_order(rows: &[(Vec<u8>, [u8; TAG_LEN])]) -> bool {
    rows.windows(2).all(|pair| pair[0].0 < pair[1].0)
}

/// The `seq` of the row `name` as a read finds it: the statement of every row
/// read, [`READ`].
fn lookup(connection: &Connection, name: &str) -> Option<i64> {
    connection
        .query_row(READ, [name], |row| row.get(0))
        .optional()
        .expect("the lookup")
}

fn page_number(bytes: &[u8]) -> usize {
    usize::try_from(u32::from_be_bytes(bytes.try_into().expect("4 bytes"))).expect("usize")
}

/// The left child of the first cell of the root of `records` and its next
/// sibling (the left child of the second cell, or the right-most child), as
/// page numbers.
fn two_sibling_leaves(bytes: &[u8], root: usize) -> (usize, usize) {
    let page = &bytes[(root - 1) * PAGE_SIZE..root * PAGE_SIZE];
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

/// `bytes` with the leaf pages `first` and `second` swapped byte for byte.
fn swapped(bytes: &[u8], first: usize, second: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    for page in [first, second] {
        assert_eq!(
            bytes[(page - 1) * PAGE_SIZE],
            LEAF_INDEX_PAGE,
            "page {page} is a leaf"
        );
    }
    let (low, high) = (first.min(second), first.max(second));
    let (head, tail) = bytes.split_at_mut((high - 1) * PAGE_SIZE);
    head[(low - 1) * PAGE_SIZE..low * PAGE_SIZE].swap_with_slice(&mut tail[..PAGE_SIZE]);
    bytes
}

/// The swapped tree holds the same rows with the same tags (so a sum over the
/// tags still matches its head) and passes `quick_check`, but a lookup of the
/// first name finds no row although the scan lists it, and the scan lists the
/// rows out of name order: the order is what the record-set check of
/// `pigeon-store` refuses.
#[test]
fn a_tree_whose_sibling_leaves_swapped_places_scans_out_of_name_order() {
    let plain = PlainFile::new();
    let rows = names("row", 0..60);
    plain.write(&rows, 0x5a);
    let (root, before) = {
        let file = open(&plain.path);
        let connection = file.connection();
        let (head, scanned) = scan(connection).expect("the file as written");
        assert!(
            head.writes == 60 && in_name_order(&scanned),
            "the file as written"
        );
        assert_eq!(
            lookup(connection, &rows[0]),
            Some(1),
            "the lookup before the swap"
        );
        let root: i64 = connection
            .query_row(
                "SELECT rootpage FROM sqlite_schema WHERE type = 'table' AND name = 'records'",
                [],
                |row| row.get(0),
            )
            .expect("root page");
        (usize::try_from(root).expect("root page"), scanned)
    };
    let bytes = plain.bytes();
    let (first, second) = two_sibling_leaves(&bytes, root);
    let copy = plain.copy("swapped.db", &swapped(&bytes, first, second));

    let file = open(&copy);
    let (head, after) = scan(file.connection()).expect("quick_check passes the tree");
    assert_eq!(head.writes, 60);
    assert_eq!(
        after.iter().collect::<BTreeSet<_>>(),
        before.iter().collect::<BTreeSet<_>>(),
        "the same rows and tags"
    );
    assert!(
        !in_name_order(&after),
        "the scan shows the tree out of name order"
    );
    assert_eq!(
        lookup(file.connection(), &rows[0]),
        None,
        "a listed name finds no row"
    );
}

/// The scan of the open check reads the b-tree in its own order: its query
/// plan has no sort step, which would hide a tree out of order.
#[test]
fn the_scan_of_the_open_check_walks_the_tree_without_a_sort_step() {
    let plain = PlainFile::new();
    let file = open(&plain.path);
    let mut statement = file
        .connection()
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
fn the_scan_of_the_open_check_ends_its_read_transaction() {
    let plain = PlainFile::new();
    plain.write(&names("row", 0..3), 0x5a);
    let file = open(&plain.path);
    assert!(scan(file.connection()).is_ok());
    assert!(file.connection().is_autocommit());
}

fn header_number(bytes: &[u8], offset: usize) -> usize {
    page_number(&bytes[offset..offset + 4])
}

fn page(bytes: &[u8], number: usize) -> &[u8] {
    &bytes[(number - 1) * PAGE_SIZE..number * PAGE_SIZE]
}

/// `newer` with its page `number` taken from `older`.
fn put_back(newer: &[u8], older: &[u8], number: usize) -> Vec<u8> {
    let mut spliced = newer.to_vec();
    spliced[(number - 1) * PAGE_SIZE..number * PAGE_SIZE].copy_from_slice(page(older, number));
    spliced
}

/// The older state has free pages on a trunk; the newer took some of them into
/// `records` and rewrote the trunk at the same page. With the older trunk page
/// put back, or the older page 1 whose header counts the older free pages, the
/// rows and the head read exactly as in the newer file, so the record-set
/// check above the backend accepts them; with the older trunk, the next writes
/// that need pages take a live leaf from the stale list, and rows of the
/// current state disappear. The scan refuses both files by `quick_check`, as
/// their free list differs from the current file; the newer file passes.
#[test]
fn an_older_freelist_trunk_or_header_put_back_fails_the_scan() {
    let plain = PlainFile::new();
    plain.write(&names("row", 0..200), 0x5a);
    plain.remove(&names("row", 40..160));
    let older = plain.bytes();
    plain.write(&names("new", 0..24), 0x6b);
    let newer = plain.bytes();

    let trunk = header_number(&older, FIRST_TRUNK);
    let (older_free, newer_free) = (
        header_number(&older, FREE_PAGES),
        header_number(&newer, FREE_PAGES),
    );
    assert_ne!(trunk, 0, "the older state has a freelist");
    assert_eq!(
        header_number(&newer, FIRST_TRUNK),
        trunk,
        "the same trunk page"
    );
    assert!(
        0 < newer_free && newer_free < older_free,
        "the newer state took some free pages: {older_free} -> {newer_free}"
    );
    assert_ne!(
        page(&older, trunk),
        page(&newer, trunk),
        "the trunk was rewritten"
    );

    let current = open(&plain.path);
    let expected = scan(current.connection()).expect("the newer file");
    drop(current);

    for (what, number) in [("the older trunk page", trunk), ("the older page 1", 1)] {
        let spliced = open(&plain.copy(&format!("{number}.db"), &put_back(&newer, &older, number)));
        assert!(
            scan_without_page_check(spliced.connection()) == expected,
            "{what}: the rows and the head are current"
        );
        assert_eq!(
            scan(spliced.connection()).err(),
            Some(BackendError::RecordSetAuthentication),
            "{what}: the scan refuses the file"
        );
    }

    // Without the refusal, the next writes that need pages take a live leaf
    // from the older trunk page.
    let written = open(&plain.copy("written.db", &put_back(&newer, &older, trunk)));
    for name in names("zzz", 0..24) {
        written
            .connection()
            .execute(
                "INSERT INTO records (name, seq, tag, value) VALUES (?1, 1, zeroblob(32), ?2)",
                params![name, vec![0x7c_u8; VALUE_LENGTH]],
            )
            .expect("a write that allocates pages");
    }
    let lost = expected
        .1
        .iter()
        .filter(|(name, _)| {
            lookup(
                written.connection(),
                std::str::from_utf8(name).expect("text"),
            )
            .is_none()
        })
        .count();
    assert!(lost > 0, "the writes overwrote a live leaf");
}
