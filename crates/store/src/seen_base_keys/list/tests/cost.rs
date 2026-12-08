// SPDX-License-Identifier: AGPL-3.0-only
//! What one fresh state reads of the list of its account: the decision reads the list once, and
//! only when the stored count is at the cap one name of each distinct prekey pair of the list, to
//! drop the entries of a pair whose rows were wiped; the write reads the list once more, its
//! compare-and-swap, and re-checks only the dead pairs of the decision, one name each (none when
//! there is none). A backend that logs every name it is asked for counts the reads.

use std::sync::{Arc, Mutex, PoisonError};

use pigeon_crypto::mothers;

use super::*;
use crate::correspondents;
use crate::database::conformance::{MemoryStore, Planting};
use crate::database::{RawHead, RawRow, RecordBackend, SetScan, Tables};
use crate::seen_base_keys::delete_pair_named;

/// The names a backend was asked to read, each with the operation.
type ReadLog = Arc<Mutex<Vec<(&'static str, String)>>>;

/// A backend that logs the name of every read it forwards.
struct NamedReads {
    inner: Box<dyn RecordBackend>,
    log: ReadLog,
}

impl NamedReads {
    fn note(&self, operation: &'static str, name: &str) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((operation, name.to_owned()));
    }
}

impl RecordBackend for NamedReads {
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError> {
        self.note("read_row", name);
        self.inner.read_row(name)
    }
    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError> {
        self.note("rows_in_range", first);
        self.inner.rows_in_range(first, end)
    }
    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.note("names_with_prefix", prefix);
        self.inner.names_with_prefix(prefix)
    }
    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.note("sum_value_lengths", first);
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
        self.inner.remove_row(name)
    }
    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        self.inner.remove_range(first, end)
    }
    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        self.inner.write_head(head)
    }
    fn begin(&self) -> Result<(), StoreError> {
        self.inner.begin()
    }
    fn commit(&self) -> Result<(), StoreError> {
        self.inner.commit()
    }
    fn rollback(&self) -> Result<(), StoreError> {
        self.inner.rollback()
    }
}

/// A database in memory over [`NamedReads`], and its log.
fn logged_database() -> (Database, ReadLog) {
    let (_, key, _) = crate::test_fixture::real_keys("base key list cost unit test password");
    let log = ReadLog::default();
    let backend = NamedReads {
        inner: MemoryStore::new().handle(Tables::Create).unwrap(),
        log: Arc::clone(&log),
    };
    let database = Database::with_backend(Box::new(backend), &key, Tables::Create).unwrap();
    (database, log)
}

/// The reads the log holds since it was cleared: of the list of `holder`, and of the
/// seen-base-key rows by prekey pair, leaving out the row of `key` (the insert reads it).
struct Reads {
    list: usize,
    probes_by_pair: Vec<(String, usize)>,
}

fn reads(log: &ReadLog, holder: &Holder, key: &BaseKeyEntry) -> Reads {
    let log = log.lock().unwrap_or_else(PoisonError::into_inner);
    let list = log
        .iter()
        .filter(|(_, name)| *name == list_name(holder))
        .count();
    let mut probes_by_pair: Vec<(String, usize)> = Vec::new();
    for (_, name) in log.iter() {
        let Some(rest) = name.strip_prefix("seen-base-key.v1.") else {
            continue;
        };
        if *name == row_name(key) {
            continue;
        }
        let pair = rest.chars().take(17).collect::<String>();
        match probes_by_pair.iter_mut().find(|(seen, _)| *seen == pair) {
            Some((_, count)) => *count += 1,
            None => probes_by_pair.push((pair, 1)),
        }
    }
    Reads {
        list,
        probes_by_pair,
    }
}

fn clear(log: &ReadLog) {
    log.lock().unwrap_or_else(PoisonError::into_inner).clear();
}

/// 254 entries over three pairs: 100 of (7, 9), 100 of (8, 10) and 54 of (11, 12).
fn three_pairs() -> Vec<BaseKeyEntry> {
    let mut all = entries(PAIR, 1..=100);
    all.extend(entries((8, 10), 1..=100));
    all.extend(entries((11, 12), 1..=54));
    all
}

/// The probes of `counted` are one per pair, for `pairs` pairs.
fn assert_one_probe_per_pair(counted: &Reads, pairs: usize) {
    assert_eq!(
        counted.probes_by_pair.len(),
        pairs,
        "{:?}",
        counted.probes_by_pair
    );
    for (pair, count) in &counted.probes_by_pair {
        assert_eq!(*count, 1, "pair {pair} probed once");
    }
}

#[test]
fn at_the_cap_the_entries_of_a_wiped_pair_are_dropped_and_the_key_is_listed_after_one_read_of_the_list_and_one_probe_per_pair()
 {
    let (database, log) = logged_database();
    let holder = Holder::of(&mothers::seed_a().unwrap());
    correspondents::add(&database, &holder.account).unwrap();
    plant_listed(&database, &holder, &three_pairs());
    let wiped = database
        .transaction(|transaction| delete_pair_named(transaction, 8, 10))
        .unwrap();
    assert_eq!(wiped, 100);
    let key = entry(PAIR, 200);
    clear(&log);

    let decided = read(&database, &holder).unwrap();
    let decision = reads(&log, &holder, &key);
    assert_eq!(decided.live(), 154);
    assert_eq!(decided.dead_pairs(), &[(8, 10)]);
    clear(&log);
    apply(&database, decided, &key).unwrap();
    let write = reads(&log, &holder, &key);

    assert_eq!(decision.list, 1, "the decision reads the list once");
    assert_one_probe_per_pair(&decision, 3);
    assert_eq!(
        write.list, 1,
        "the write reads the list once, its compare-and-swap"
    );
    assert_one_probe_per_pair(&write, 1);
    assert_eq!(
        write.probes_by_pair[0].0, "00000008.0000000a",
        "the write re-checks the dead pair only"
    );
    let mut kept = entries(PAIR, 1..=100);
    kept.push(key);
    kept.extend(entries((11, 12), 1..=54));
    assert_eq!(stored(&database, &list_name(&holder)), Some(layout(&kept)));
}

#[test]
fn below_the_cap_the_list_is_read_once_no_pair_is_probed_and_no_entry_is_dropped() {
    let (database, log) = logged_database();
    let holder = Holder::of(&mothers::seed_a().unwrap());
    correspondents::add(&database, &holder.account).unwrap();
    let mut planted = entries(PAIR, 1..=5);
    planted.extend(entries((8, 10), 1..=5));
    plant_listed(&database, &holder, &planted);
    database
        .transaction(|transaction| delete_pair_named(transaction, 8, 10))
        .unwrap();
    let key = entry(PAIR, 6);
    clear(&log);

    let decided = read(&database, &holder).unwrap();
    let decision = reads(&log, &holder, &key);
    assert_eq!(decided.live(), 10, "below the cap every entry counts");
    assert_eq!(decided.dead_pairs(), Vec::<(u32, u32)>::new());
    clear(&log);
    apply(&database, decided, &key).unwrap();
    let write = reads(&log, &holder, &key);

    assert_eq!(decision.list, 1, "the decision reads the list once");
    assert_eq!(
        decision.probes_by_pair,
        Vec::new(),
        "no probe below the cap"
    );
    assert_eq!(
        write.list, 1,
        "the write reads the list once, its compare-and-swap"
    );
    assert_eq!(write.probes_by_pair, Vec::new(), "the write probes no pair");
    let mut kept = entries(PAIR, 1..=6);
    kept.extend(entries((8, 10), 1..=5));
    assert_eq!(stored(&database, &list_name(&holder)), Some(layout(&kept)));
}

#[test]
fn a_refusal_at_the_cap_reads_the_list_once_probes_each_pair_once_and_writes_nothing() {
    let (database, log) = logged_database();
    let holder = Holder::of(&mothers::seed_a().unwrap());
    correspondents::add(&database, &holder.account).unwrap();
    plant_listed(&database, &holder, &three_pairs());
    let key = entry(PAIR, 200);
    clear(&log);

    let decided = read(&database, &holder).unwrap();
    let decision = reads(&log, &holder, &key);

    assert_eq!(decided.live(), 254);
    assert!(base_key_room(FULL, decided).is_err());
    assert_eq!(decision.list, 1, "the decision reads the list once");
    assert_one_probe_per_pair(&decision, 3);
    assert_eq!(
        stored(&database, &list_name(&holder)),
        Some(layout(&three_pairs()))
    );
}
