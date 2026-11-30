// SPDX-License-Identifier: AGPL-3.0-only
//! A page that fails its `SQLCipher` HMAC fails the operation (spec section
//! 3.3.10).
//!
//! `SQLCipher` zeroes a page whose HMAC fails and hands it to `SQLite` as read:
//! an overflow page comes back as a zero value tail with no error, and the
//! connection reads zeros from then on. The store reads `PRAGMA cipher_status`
//! after every statement and fails the statement with
//! `StoreError::ContainerAuthentication` when it is not `1`. These tests tamper with
//! a real file (a real `SQLCipher` database, real keys) whose values are large
//! enough to spill into overflow pages: 1000 bytes (one overflow page) and 5000
//! bytes (a chain of two). The open runs `PRAGMA quick_check` and reads the
//! tag of every row (the check of the record set, ADR 0002 section 2.12), so
//! it reads every page in use (b-tree, overflow and freelist trunk pages; a
//! free leaf page is listed, not read, and holds no row), and a page in use
//! tampered at rest already fails the open with
//! `StoreError::ContainerAuthentication`; such a failed open counts as the refusal
//! of the operation. The pages the open read stay in the page cache of the
//! connection, so the cases of a page changed while a connection is open (3.3,
//! 3.4) also commit through a second handle on the file, as any other writer
//! does: the reader then sees a new change counter on page 1, drops its cache
//! and reads the changed page from the file.

use super::support::keys::{PAGE_SIZE, real_keys};
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use std::path::PathBuf;

mod splice;

const ROWS_1000: usize = 8;
const ROWS_5000: usize = 4;
/// The record the single-record operations work on: the last of each size.
const TARGETS: [&str; 2] = ["row-1000-07", "row-5000-03"];

/// What one operation observed: the value it returned, if it returned one.
type Seen = Option<Vec<u8>>;

/// A profile file with its key and the rows in it.
struct Profile {
    directory: tempfile::TempDir,
    key: DatabaseKey,
    original: Vec<u8>,
    pages: usize,
    rows: Vec<(String, Vec<u8>)>,
}

fn profile() -> Profile {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let (_, key, _) = real_keys();
    let rows: Vec<(String, Vec<u8>)> = (0..ROWS_1000)
        .map(|row| (format!("row-1000-{row:02}"), 1000))
        .chain((0..ROWS_5000).map(|row| (format!("row-5000-{row:02}"), 5000)))
        .enumerate()
        .map(|(index, (name, length))| (name, vec![u8::try_from(index).unwrap() + 1; length]))
        .collect();
    let database = Database::create(&path, &key).unwrap();
    for (name, value) in &rows {
        database.put(name, value).unwrap();
    }
    drop(database);
    let original = std::fs::read(&path).unwrap();
    assert_eq!(original.len() % PAGE_SIZE, 0, "whole pages");
    let pages = original.len() / PAGE_SIZE;
    assert!(
        pages > rows.len() + 1,
        "overflow pages exist: {pages} pages for {} rows",
        rows.len()
    );
    Profile {
        directory,
        key,
        original,
        pages,
        rows,
    }
}

impl Profile {
    fn copy_path(&self) -> PathBuf {
        self.directory.path().join("copy.db")
    }

    /// `bytes` as the file of the profile, opened with its key.
    fn open(&self, bytes: &[u8]) -> Database {
        self.try_open(bytes).unwrap()
    }

    /// `bytes` as the file of the profile, opened with its key, or the
    /// refusal of the open.
    fn try_open(&self, bytes: &[u8]) -> Result<Database, StoreError> {
        crate::test_files::write(self.copy_path(), bytes).unwrap();
        Database::open(&self.copy_path(), &self.key)
    }

    /// The file with one ciphertext byte of page index `page` flipped.
    fn flipped(&self, page: usize) -> Vec<u8> {
        let mut bytes = self.original.clone();
        bytes[page * PAGE_SIZE + 100] ^= 0x01;
        bytes
    }

    /// The file with page index `source` copied over page index `target`.
    fn copied(&self, source: usize, target: usize) -> Vec<u8> {
        let mut bytes = self.original.clone();
        bytes.copy_within(
            source * PAGE_SIZE..(source + 1) * PAGE_SIZE,
            target * PAGE_SIZE,
        );
        assert_ne!(bytes, self.original, "page {source} differs from {target}");
        bytes
    }

    /// The file of the profile opened, then the page index `page` changed on
    /// disk while it is open, and a commit of a second handle on the file, so
    /// the returned connection reads the changed page at its next statement.
    fn changed_after_open(&self, page: usize) -> Database {
        let reader = self.open(&self.original);
        let writer = Database::open(&self.copy_path(), &self.key).unwrap();
        crate::test_files::write(self.copy_path(), self.flipped(page)).unwrap();
        writer
            .put("writer-row", b"a commit of another handle")
            .unwrap();
        reader
    }

    fn value(&self, name: &str) -> &[u8] {
        &self.rows.iter().find(|(row, _)| row == name).unwrap().1
    }
}

type Operation = fn(&Database, &str, &[u8]) -> Result<Seen, StoreError>;

/// The operations of case 3.1, each as what it returns for the record `name`
/// whose stored value is `original`. A write that does not do what it was
/// asked (a compare-and-swap that finds another value) returns a marker no
/// untampered run has, so it can never pass as the untampered result.
const OPERATIONS: [(&str, Operation); 6] = [
    ("get", |database, name, _| {
        database.get(name).map(|value| value.map(|v| v.to_vec()))
    }),
    ("transaction get", |database, name, _| {
        database
            .transaction(|transaction| transaction.get(name))
            .map(|value| value.map(|v| v.to_vec()))
    }),
    (
        "replace_if with the original value",
        |database, name, original| {
            database
                .replace_if(name, original, b"replacement")
                .map(|replaced| Some(vec![u8::from(replaced)]))
        },
    ),
    ("put over the row", |database, name, _| {
        database.put(name, b"replacement").map(|()| None)
    }),
    ("delete of the row", |database, name, _| {
        database.delete(name).map(|()| None)
    }),
    ("transaction commit after a get", |database, name, _| {
        database.transaction(|transaction| {
            let value = transaction.get(name)?;
            Ok::<_, StoreError>(value.map(|v| v.to_vec()))
        })
    }),
];

/// `true` when `result` is the refusal; panics on any other outcome than the
/// untampered result.
fn refused_or_untampered<T: PartialEq + std::fmt::Debug>(
    result: Result<T, StoreError>,
    untampered: &T,
    what: &str,
) -> bool {
    match result {
        Ok(seen) => {
            assert_eq!(&seen, untampered, "{what}: a changed result");
            false
        }
        Err(StoreError::ContainerAuthentication) => true,
        Err(other) => panic!("{what}: {other:?} instead of the page authentication error"),
    }
}

/// The refusal of an operation, whatever it returns when it succeeds.
fn refusal<T>(result: Result<T, StoreError>) -> Option<StoreError> {
    result.err()
}

/// 3.1: with one ciphertext byte of any page after the header flipped, an
/// operation returns what it returns on the untampered file or the refusal,
/// both when the page is flipped at rest (the open may refuse it) and when it
/// is flipped while the connection is open (the open passed, the operation
/// reads the changed page); and in each of the two, each operation is refused
/// for at least one page (the record's own overflow page).
#[test]
fn every_op_on_a_tampered_page_fails_and_never_returns_a_changed_value() {
    let profile = profile();
    for name in TARGETS {
        let original = profile.value(name);
        for (label, operation) in OPERATIONS {
            let untampered = operation(&profile.open(&profile.original), name, original).unwrap();
            let at_rest = (1..profile.pages)
                .filter(|&page| {
                    let opened = profile.try_open(&profile.flipped(page));
                    refused_or_untampered(
                        opened.and_then(|database| operation(&database, name, original)),
                        &untampered,
                        &format!("{label} of {name} with page {page} flipped at rest"),
                    )
                })
                .count();
            assert!(
                at_rest > 0,
                "{label} of {name}: no page flipped at rest makes it fail"
            );
            let in_session = (1..profile.pages)
                .filter(|&page| {
                    refused_or_untampered(
                        operation(&profile.changed_after_open(page), name, original),
                        &untampered,
                        &format!("{label} of {name} with page {page} flipped after the open"),
                    )
                })
                .count();
            assert!(
                in_session > 0,
                "{label} of {name}: no page flipped after the open makes it fail"
            );
        }
    }
}

/// 3.2: with one page copied over another, a read of every row and the list of
/// the names return the untampered result or the refusal.
#[test]
fn a_page_copied_over_another_page_fails_and_never_returns_a_changed_value() {
    let profile = profile();
    let names: Vec<String> = profile.rows.iter().map(|(name, _)| name.clone()).collect();
    let (mut get_refusals, mut list_refusals) = (0, 0);
    for target in 1..profile.pages {
        // The next page after it (the first page after the header for the
        // last one) and the page before it (the last page for the first one).
        let next = if target + 1 < profile.pages {
            target + 1
        } else {
            1
        };
        let previous = if target > 1 {
            target - 1
        } else {
            profile.pages - 1
        };
        for source in [next, previous] {
            let bytes = profile.copied(source, target);
            let what = format!("page {source} copied over page {target}");
            let opened = profile.try_open(&bytes);
            for (name, value) in &profile.rows {
                let read = opened
                    .as_ref()
                    .map_err(|error| *error)
                    .and_then(|database| database.get(name))
                    .map(|stored| stored.map(|v| v.to_vec()));
                get_refusals +=
                    usize::from(refused_or_untampered(read, &Some(value.clone()), &what));
            }
            let listed = profile
                .try_open(&bytes)
                .and_then(|database| database.names_with_prefix("row-"));
            list_refusals += usize::from(refused_or_untampered(listed, &names, &what));
        }
    }
    assert!(get_refusals > 0, "a get fails for some copied page");
    assert!(list_refusals > 0, "the listing fails for some copied page");
}

/// 3.3: after the first refusal every later operation of the connection is
/// refused, an untampered row included; the untouched file still reads.
#[test]
fn after_one_page_authentication_failure_every_later_op_fails() {
    let profile = profile();
    let target = TARGETS[0];
    // A page of the record's own (its overflow page), changed after the open,
    // and a row whose pages are all intact: that row reads before the failure.
    let (tampered, intact) = (1..profile.pages)
        .find_map(|page| {
            profile
                .changed_after_open(page)
                .get(target)
                .is_err()
                .then_some(())?;
            let intact = profile
                .rows
                .iter()
                .map(|(name, _)| name.as_str())
                .find(|name| {
                    profile
                        .changed_after_open(page)
                        .get(name)
                        .is_ok_and(|value| value.is_some())
                })?;
            Some((page, intact))
        })
        .expect("a page that fails the record and spares another row");
    let database = profile.changed_after_open(tampered);
    assert_eq!(
        database.get(intact).unwrap().as_deref().map(Vec::as_slice),
        Some(profile.value(intact)),
        "the intact row reads before the failure"
    );
    assert_eq!(
        refusal(database.get(target)),
        Some(StoreError::ContainerAuthentication)
    );

    let refused = Some(StoreError::ContainerAuthentication);
    assert_eq!(refusal(database.get(intact)), refused, "get");
    assert_eq!(refusal(database.names_with_prefix("row-")), refused, "list");
    assert_eq!(refusal(database.put("row-new", b"value")), refused, "put");
    assert_eq!(
        refusal(database.put_if_absent("row-new", b"value")),
        refused,
        "put_if_absent"
    );
    assert_eq!(
        refusal(database.replace_if(intact, profile.value(intact), b"value")),
        refused,
        "replace_if"
    );
    assert_eq!(refusal(database.delete(intact)), refused, "delete");
    assert_eq!(
        refusal(database.transaction(|_| Ok::<_, StoreError>(()))),
        refused,
        "a transaction opened after the failure"
    );
    assert_eq!(
        refusal(database.transaction(|transaction| transaction.get(intact))),
        refused,
        "a read inside a transaction after the failure"
    );
    drop(database);

    let reopened = profile.open(&profile.original);
    for (name, value) in &profile.rows {
        assert_eq!(
            reopened.get(name).unwrap().as_deref().map(Vec::as_slice),
            Some(value.as_slice()),
            "{name} reads again on the untouched file"
        );
    }
}

/// 3.4: a page changed on disk while the connection is open (after the open
/// read every page in use), once another handle committed, fails the read of
/// the page, never returns another value.
#[test]
fn a_page_changed_after_open_fails_the_read() {
    let profile = profile();
    let mut refusals = 0;
    for page in 2..profile.pages {
        let database = profile.changed_after_open(page);
        for (name, value) in &profile.rows {
            let read = database.get(name).map(|stored| stored.map(|v| v.to_vec()));
            refusals += usize::from(refused_or_untampered(
                read,
                &Some(value.clone()),
                &format!("get of {name} with page {page} changed after the open"),
            ));
        }
    }
    assert!(refusals > 0, "a page changed after the open fails a get");
}

/// 3.5: a wrong key, and a flipped byte of page 1 (the header page: the salt
/// and the first ciphertext), are a wrong database key, never an
/// authentication failure of a page.
#[test]
fn a_wrong_key_still_reads_as_wrong_database_key() {
    let profile = profile();
    let path = profile.copy_path();
    crate::test_files::write(&path, &profile.original).unwrap();
    let (_, other_key, _) = real_keys();
    assert_eq!(
        Database::open(&path, &other_key).err(),
        Some(StoreError::KeyRefused)
    );
    for offset in [3, 100] {
        let mut bytes = profile.original.clone();
        bytes[offset] ^= 0x01;
        crate::test_files::write(&path, &bytes).unwrap();
        assert_eq!(
            Database::open(&path, &profile.key).err(),
            Some(StoreError::KeyRefused),
            "byte {offset} of page 1 flipped"
        );
    }
}

/// 3.6: a store connection authenticates every page (HMAC on) and keeps no
/// plain header, and its status is good after the open and after a full read.
#[test]
fn the_store_connection_authenticates_every_page() {
    let profile = profile();
    let database = profile.open(&profile.original);
    assert_eq!(database.pragma("cipher_use_hmac").unwrap(), "1");
    assert_eq!(
        database.pragma("cipher_plaintext_header_size").unwrap(),
        "0"
    );
    assert_eq!(database.pragma("cipher_status").unwrap(), "1", "after open");
    for (name, value) in &profile.rows {
        assert_eq!(
            database.get(name).unwrap().as_deref().map(Vec::as_slice),
            Some(value.as_slice())
        );
    }
    assert_eq!(
        database.names_with_prefix("row-").unwrap().len(),
        profile.rows.len()
    );
    assert_eq!(
        database.pragma("cipher_status").unwrap(),
        "1",
        "after a full read"
    );
}
