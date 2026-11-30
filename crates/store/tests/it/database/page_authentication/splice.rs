// SPDX-License-Identifier: AGPL-3.0-only
//! An old page of the same file put back at its own page number (ADR 0002
//! section 2.12).
//!
//! The `SQLCipher` page HMAC covers the page ciphertext, its IV and its page
//! number, and nothing that names the version of the file. A page of an older
//! copy of `profile.db`, written back at its own page number, passes its HMAC.
//! Before the record tags and the record-set sum, such a page
//!
//! - rolled back only the records of one leaf page while the records on the
//!   other leaves stayed current (a partial restore), and
//! - joined the old local part of one record with the current overflow tail of
//!   another, when an old leaf cell pointed to an overflow page that now holds
//!   another record,
//!
//! with `cipher_status` at `1`. These tests build two versions of a real file
//! (real `SQLCipher`, real keys), put pages of the old version into the new
//! one, and require that the open is refused by the record layer
//! (`RecordSetAuthentication` or `RecordAuthentication`). A
//! `ContainerAuthentication` would mean that the splice never reached the record
//! layer, so it fails the test too. The positive controls open the whole newer
//! file, the whole older file (a whole-file rollback is still accepted risk R7
//! of ADR 0002 section 2.10) and the newer file with every rewritten page put
//! back, which is the older state.

use crate::database::support::keys::{PAGE_SIZE, real_keys};
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;

/// Records of the rollback case: enough small records for several leaf pages.
const SMALL_RECORDS: usize = 48;
/// The length of a small record: no overflow page.
const SMALL_LENGTH: usize = 200;
/// The length of the records of the overflow case: one overflow page each
/// (an index leaf of a 4096-byte page keeps at most about 980 bytes local).
const OVERFLOW_LENGTH: usize = 1000;

/// The records of one state of the file, as `(name, value)`.
type Records = Vec<(String, Vec<u8>)>;

/// An older and a newer version of one profile file, with its key.
struct Versions {
    directory: tempfile::TempDir,
    key: DatabaseKey,
    older: Vec<u8>,
    newer: Vec<u8>,
}

impl Versions {
    /// Writes `records` into a new file (the older version), then applies
    /// `change` to it (the newer version).
    fn build(records: &Records, change: impl FnOnce(&Database)) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let (_, key, _) = real_keys();
        let database = Database::create(&path, &key).unwrap();
        for (name, value) in records {
            database.put(name, value).unwrap();
        }
        drop(database);
        let older = std::fs::read(&path).unwrap();
        let database = Database::open(&path, &key).unwrap();
        change(&database);
        drop(database);
        let newer = std::fs::read(&path).unwrap();
        assert_eq!(older.len() % PAGE_SIZE, 0, "whole pages");
        assert_eq!(
            older.len(),
            newer.len(),
            "the change reuses the pages of the older version"
        );
        Self {
            directory,
            key,
            older,
            newer,
        }
    }

    /// The page indexes whose bytes differ between the two versions: the
    /// pages the change rewrote, the header page 0 included.
    fn rewritten_pages(&self) -> Vec<usize> {
        (0..self.newer.len() / PAGE_SIZE)
            .filter(|&page| page_of(&self.older, page) != page_of(&self.newer, page))
            .collect()
    }

    /// The newer version with the pages `pages` of the older version put back
    /// at their own places.
    fn spliced(&self, pages: &[usize]) -> Vec<u8> {
        let mut bytes = self.newer.clone();
        for &page in pages {
            bytes[page * PAGE_SIZE..(page + 1) * PAGE_SIZE]
                .copy_from_slice(page_of(&self.older, page));
        }
        bytes
    }

    /// `bytes` as a profile file, opened with the key.
    fn open(&self, bytes: &[u8]) -> Result<Database, StoreError> {
        let path = self.directory.path().join("spliced.db");
        crate::test_files::write(&path, bytes).unwrap();
        Database::open(&path, &self.key)
    }
}

fn page_of(bytes: &[u8], page: usize) -> &[u8] {
    &bytes[page * PAGE_SIZE..(page + 1) * PAGE_SIZE]
}

/// The value of every name of `expected` in `database`, compared with it.
fn assert_reads(database: &Database, expected: &Records, what: &str) {
    for (name, value) in expected {
        assert_eq!(
            database.get(name).unwrap().as_deref().map(Vec::as_slice),
            Some(value.as_slice()),
            "{what}: {name}"
        );
    }
}

/// What the record layer did with a spliced file.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The open was refused by the record layer, with this error.
    OpenRefused(StoreError),
    /// The file opened, and a read was refused by its tag.
    ReadRefused,
    /// The file opened and read the newer state.
    Newer,
}

/// What a spliced file gave: a refusal of the record layer, at the open or at
/// a read, or the newer state. Never the page layer, never another error,
/// never an older or a mixed value, and none of the names of `absent`.
fn outcome(
    opened: Result<Database, StoreError>,
    newer: &Records,
    absent: &[&str],
    what: &str,
) -> Outcome {
    let database = match opened {
        Err(error @ (StoreError::RecordSetAuthentication | StoreError::RecordAuthentication)) => {
            return Outcome::OpenRefused(error);
        }
        Err(other) => panic!("{what}: {other:?} instead of a refusal of the record layer"),
        Ok(database) => database,
    };
    let names = newer
        .iter()
        .map(|(name, value)| (name.as_str(), Some(value.as_slice())))
        .chain(absent.iter().map(|name| (*name, None)));
    for (name, expected) in names {
        match database.get(name) {
            Err(StoreError::RecordAuthentication) => return Outcome::ReadRefused,
            Err(other) => panic!("{what}: {name}: {other:?} instead of a refusal of its tag"),
            Ok(value) => assert_eq!(
                value.as_deref().map(Vec::as_slice),
                expected,
                "{what}: {name}"
            ),
        }
    }
    Outcome::Newer
}

fn small_records() -> Records {
    (0..SMALL_RECORDS)
        .map(|index| {
            let fill = u8::try_from(index).unwrap() + 1;
            (format!("record-{index:02}"), vec![fill; SMALL_LENGTH])
        })
        .collect()
}

/// The first and the last record change in place (same length, new bytes), so
/// they sit on different leaf pages of the newer version. Any rewritten page
/// of the older version put back alone fails the open or reads the newer
/// state, and at least the two leaves of the changed records fail it; the
/// whole older and newer files open.
#[test]
fn an_old_leaf_page_put_back_does_not_roll_back_its_records_alone() {
    let older = small_records();
    let mut newer = older.clone();
    newer[0].1 = vec![0xe1; SMALL_LENGTH];
    newer[SMALL_RECORDS - 1].1 = vec![0xe2; SMALL_LENGTH];
    let changed = [newer[0].clone(), newer[SMALL_RECORDS - 1].clone()];
    let versions = Versions::build(&older, |database| {
        for (name, value) in &changed {
            database.put(name, value).unwrap();
        }
    });
    let rewritten = versions.rewritten_pages();
    assert!(
        rewritten.len() >= 3,
        "the header and the two leaves of the changed records: {rewritten:?}"
    );
    let refusals = rewritten
        .iter()
        .filter(|&&page| {
            let what = format!("page {page} of the older version put back");
            outcome(
                versions.open(&versions.spliced(&[page])),
                &newer,
                &[],
                &what,
            ) != Outcome::Newer
        })
        .count();
    assert!(refusals >= 2, "both changed leaves are refused: {refusals}");

    assert_reads(
        &versions.open(&versions.newer).unwrap(),
        &newer,
        "the newer file",
    );
    assert_reads(
        &versions.open(&versions.older).unwrap(),
        &older,
        "the older file",
    );
    let every_page = versions.open(&versions.spliced(&rewritten)).unwrap();
    assert_reads(&every_page, &older, "every rewritten page put back");
}

/// The record `a` (one overflow page) is deleted and `b` (one overflow page)
/// written, so `b` takes the freed overflow page of `a`. The older leaf put
/// back holds the cell of `a`, which points to that page: the open is refused
/// by the sum, and the local part of `a` joined to the tail of `b` is never
/// returned. The older overflow page put back under the cell of `b` joins the
/// local part of `b` to the tail of `a`: the read of `b` is refused by its
/// tag.
#[test]
fn an_old_leaf_page_over_a_reused_overflow_page_does_not_join_two_records() {
    let older: Records = vec![("a".to_owned(), vec![0xaa; OVERFLOW_LENGTH])];
    let newer: Records = vec![("b".to_owned(), vec![0xbb; OVERFLOW_LENGTH])];
    let versions = Versions::build(&older, |database| {
        database.delete("a").unwrap();
        database.put("b", &newer[0].1).unwrap();
    });
    let outcomes: Vec<Outcome> = versions
        .rewritten_pages()
        .into_iter()
        .map(|page| {
            let what = format!("page {page} of the older version put back");
            outcome(
                versions.open(&versions.spliced(&[page])),
                &newer,
                &["a"],
                &what,
            )
        })
        .collect();
    assert!(
        outcomes.contains(&Outcome::OpenRefused(StoreError::RecordSetAuthentication)),
        "the old leaf, which brings the cell of a back, fails the open: {outcomes:?}"
    );
    assert!(
        outcomes.contains(&Outcome::ReadRefused),
        "the old overflow page under the cell of b fails the read of b: {outcomes:?}"
    );

    assert_reads(
        &versions.open(&versions.newer).unwrap(),
        &newer,
        "the newer file",
    );
    assert_reads(
        &versions.open(&versions.older).unwrap(),
        &older,
        "the older file",
    );
}
