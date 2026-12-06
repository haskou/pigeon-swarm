// SPDX-License-Identifier: AGPL-3.0-only
//! The suite on the in-memory backend, and its negative controls: backends
//! that each break one rule, and the case of the suite or the refusal of the
//! store that names each of them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use zeroize::Zeroizing;

use super::memory::MemoryBackend;
use super::recording::Recording;
use super::suite::CASES;
use super::{MemoryStore, Planting, failing_cases, run_all};
use crate::database::{Database, RawHead, RawRow, RecordBackend, SetScan, TAG_LEN, Tables};
use crate::error::StoreError;
use crate::test_fixture::real_keys;

#[test]
fn the_memory_backend_passes_the_conformance_suite() {
    let (_, key, _) = real_keys("memory conformance unit test password");
    run_all(&|| Box::new(MemoryStore::new()), &key);
}

/// A memory store whose handles log every operation into one log.
struct Logged {
    store: MemoryStore,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl Planting for Logged {
    fn handle(&self, tables: Tables) -> Result<Box<dyn RecordBackend>, StoreError> {
        Ok(Box::new(Recording {
            inner: self.store.handle(tables)?,
            log: Arc::clone(&self.log),
        }))
    }

    fn fail_container(&self) {
        self.store.fail_container();
    }
}

/// Every case drives the backend under test (an empty case proves nothing),
/// and every case passes through the logging backend that one case uses, so
/// that backend forwards each operation and its result as they are.
#[test]
fn every_case_drives_the_backend_and_passes_through_the_logging_backend() {
    let (_, key, _) = real_keys("logged backend unit test password");
    for (name, case) in CASES {
        let store = Logged {
            store: MemoryStore::new(),
            log: Arc::default(),
        };
        case(&store, &key);
        let log = store.log.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(!log.is_empty(), "{name}: no call reached the backend");
    }
}

/// The one thing a broken backend gets wrong.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// `remove_range` removes past `end`.
    RangeIgnoresEnd,
    /// The head is never stored, so a commit holds the rows and not the head.
    CommitDropsHead,
    /// `begin`, `commit` and `rollback` do nothing: no writer is excluded.
    BeginDoesNotExclude,
    /// `read_row` returns the first value it read of a name, after a write too.
    StaleRead,
    /// `remove_row` removes nothing and reports that no row was there.
    RemoveRowFindsNothing,
    /// `remove_range` removes its rows and reports one more.
    RangeMiscounts,
}

/// A memory store whose handles carry `fault`.
struct Broken {
    store: MemoryStore,
    fault: Fault,
}

impl Planting for Broken {
    fn handle(&self, tables: Tables) -> Result<Box<dyn RecordBackend>, StoreError> {
        Ok(Box::new(BrokenBackend {
            inner: self.store.handle(tables)?,
            fault: self.fault,
            seen: Mutex::new(BTreeMap::new()),
        }))
    }

    fn fail_container(&self) {
        self.store.fail_container();
    }
}

/// A row as `(seq, tag, value)`.
type SeenRow = (u64, [u8; 32], Vec<u8>);

struct BrokenBackend {
    inner: Box<dyn RecordBackend>,
    fault: Fault,
    /// The first row read under each name, for [`Fault::StaleRead`].
    seen: Mutex<BTreeMap<String, SeenRow>>,
}

impl RecordBackend for BrokenBackend {
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError> {
        let row = self.inner.read_row(name)?;
        if !matches!(self.fault, Fault::StaleRead) {
            return Ok(row);
        }
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(row) = row {
            seen.entry(name.to_owned())
                .or_insert_with(|| (row.seq, row.tag, row.value.to_vec()));
        }
        Ok(seen.get(name).map(|(seq, tag, value)| RawRow {
            seq: *seq,
            tag: *tag,
            value: Zeroizing::new(value.clone()),
        }))
    }
    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError> {
        self.inner.rows_in_range(first, end)
    }
    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.inner.names_with_prefix(prefix)
    }
    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.inner.sum_value_lengths(first, end)
    }
    fn scan_set(&self) -> Result<SetScan, StoreError> {
        self.inner.scan_set()
    }
    fn read_head(&self) -> Result<RawHead, StoreError> {
        self.inner.read_head()
    }
    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        self.inner.write_row(name, row)
    }
    fn remove_row(&self, name: &str) -> Result<bool, StoreError> {
        match self.fault {
            Fault::RemoveRowFindsNothing => Ok(false),
            _ => self.inner.remove_row(name),
        }
    }
    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        match self.fault {
            Fault::RangeIgnoresEnd => self.inner.remove_range(first, "\u{10ffff}"),
            Fault::RangeMiscounts => Ok(self.inner.remove_range(first, end)? + 1),
            _ => self.inner.remove_range(first, end),
        }
    }
    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        match self.fault {
            Fault::CommitDropsHead => Ok(()),
            _ => self.inner.write_head(head),
        }
    }
    fn begin(&self) -> Result<(), StoreError> {
        match self.fault {
            Fault::BeginDoesNotExclude => Ok(()),
            _ => self.inner.begin(),
        }
    }
    fn commit(&self) -> Result<(), StoreError> {
        match self.fault {
            Fault::BeginDoesNotExclude => Ok(()),
            _ => self.inner.commit(),
        }
    }
    fn rollback(&self) -> Result<(), StoreError> {
        match self.fault {
            Fault::BeginDoesNotExclude => Ok(()),
            _ => self.inner.rollback(),
        }
    }
}

/// Each broken backend fails the case of the rule it breaks, so the suite
/// fires on each (the negative control of an in-house check).
#[test]
fn the_suite_names_the_case_each_broken_backend_fails() {
    let (_, key, _) = real_keys("broken backend unit test password");
    for (fault, case) in [
        (Fault::RangeIgnoresEnd, "a range is first <= name < end"),
        (
            Fault::CommitDropsHead,
            "a failed transaction stores no row and no head",
        ),
        (
            Fault::BeginDoesNotExclude,
            "begin excludes a second writer until the commit",
        ),
        (Fault::StaleRead, "put replaces the value a read finds"),
    ] {
        let failing = failing_cases(
            &|| {
                Box::new(Broken {
                    store: MemoryStore::new(),
                    fault,
                })
            },
            &key,
        );
        assert!(failing.contains(&case), "{fault:?}: {failing:?}");
    }
}

/// A row as the store keeps it: `(name, seq, tag, value)`.
type StoredRow = (String, u64, [u8; TAG_LEN], Vec<u8>);

/// Every raw row and the head of `store`, read below the tags.
fn raw_state(store: &dyn Planting) -> (Vec<StoredRow>, RawHead) {
    let raw = store.handle(Tables::Require).expect("a raw handle");
    let rows = raw
        .rows_in_range("", "\u{10ffff}")
        .expect("raw rows")
        .into_iter()
        .map(|(name, row)| (name, row.seq, row.tag, row.value.to_vec()))
        .collect();
    (rows, raw.read_head().expect("raw head"))
}

/// A removal that the backend did not do as the store read it never reaches
/// the head: [`Database::delete`] over a `remove_row` that finds no row and
/// `delete_name_range` over a `remove_range` of another count each return
/// [`StoreError::RecordSetAuthentication`], and the raw rows and the head stay
/// as they were (a head that carried the removal would refuse the next open).
#[test]
fn a_removal_the_backend_did_not_do_as_read_is_refused_and_changes_nothing() {
    let (_, key, _) = real_keys("miscounted removal unit test password");
    for fault in [Fault::RemoveRowFindsNothing, Fault::RangeMiscounts] {
        let store = Broken {
            store: MemoryStore::new(),
            fault,
        };
        let database = Database::with_backend(
            store
                .handle(Tables::Create)
                .expect("a handle that makes the store"),
            &key,
            Tables::Create,
        )
        .expect("the creation");
        database.put("a.1", b"one").expect("put");
        database.put("a.2", b"two").expect("put");
        let before = raw_state(&store);
        let refused = if matches!(fault, Fault::RemoveRowFindsNothing) {
            database.delete("a.1")
        } else {
            database
                .transaction(|transaction| transaction.delete_name_range("a.", "a/"))
                .map(drop)
        };
        assert_eq!(
            refused,
            Err(StoreError::RecordSetAuthentication),
            "{fault:?}"
        );
        assert!(raw_state(&store) == before, "{fault:?}: the store changed");
    }
}

#[test]
#[should_panic(expected = "a range is first <= name < end")]
fn run_all_panics_naming_the_failed_case() {
    let (_, key, _) = real_keys("run_all unit test password");
    run_all(
        &|| {
            Box::new(Broken {
                store: MemoryStore::new(),
                fault: Fault::RangeIgnoresEnd,
            })
        },
        &key,
    );
}

/// The stored values may be secrets: no type of the port and no test backend
/// prints one. (No serialization either: the crate has no serde.)
#[test]
fn the_rows_of_the_port_and_the_test_backend_cannot_be_printed() {
    // The positive control: the probe sees a bound a type has.
    assert!(implements!(RawHead: Copy));
    assert!(!implements!(RawRow: std::fmt::Debug));
    assert!(!implements!(RawRow: std::fmt::Display));
    assert!(!implements!(RawHead: std::fmt::Debug));
    assert!(!implements!(RawHead: std::fmt::Display));
    assert!(!implements!(SetScan: std::fmt::Debug));
    assert!(!implements!(SetScan: std::fmt::Display));
    assert!(!implements!(MemoryStore: std::fmt::Debug));
    assert!(!implements!(MemoryStore: std::fmt::Display));
    assert!(!implements!(MemoryBackend: std::fmt::Debug));
    assert!(!implements!(MemoryBackend: std::fmt::Display));
}
