// SPDX-License-Identifier: AGPL-3.0-only
//! A backend that logs each operation it forwards with the record name it was asked for, so a
//! case sees the order of the calls `Database` makes and the names they read.

use std::sync::{Arc, Mutex, PoisonError};

use crate::database::{RawHead, RawRow, RecordBackend, SetScan};
use crate::error::StoreError;

/// One forwarded call: the operation and the record name it was asked for (the first name of a
/// range, the prefix of a prefix read; empty for an operation that names no record).
pub(crate) type Call = (&'static str, String);

/// The calls a [`Recording`] forwarded, oldest first.
pub(crate) type CallLog = Arc<Mutex<Vec<Call>>>;

/// The operations of `calls`, in order, without the names.
pub(crate) fn operations(calls: &[Call]) -> Vec<&'static str> {
    calls.iter().map(|(operation, _)| *operation).collect()
}

/// A backend that logs every operation it forwards with its name.
pub(crate) struct Recording {
    pub(crate) inner: Box<dyn RecordBackend>,
    pub(crate) log: CallLog,
}

impl Recording {
    fn note(&self, operation: &'static str, name: &str) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((operation, name.to_owned()));
    }
}

impl RecordBackend for Recording {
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
        self.note("scan_set", "");
        self.inner.scan_set()
    }
    fn read_head(&self) -> Result<RawHead, StoreError> {
        self.note("read_head", "");
        self.inner.read_head()
    }
    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        self.note("write_row", name);
        self.inner.write_row(name, row)
    }
    fn remove_row(&self, name: &str) -> Result<bool, StoreError> {
        self.note("remove_row", name);
        self.inner.remove_row(name)
    }
    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        self.note("remove_range", first);
        self.inner.remove_range(first, end)
    }
    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        self.note("write_head", "");
        self.inner.write_head(head)
    }
    fn begin(&self) -> Result<(), StoreError> {
        self.note("begin", "");
        self.inner.begin()
    }
    fn commit(&self) -> Result<(), StoreError> {
        self.note("commit", "");
        self.inner.commit()
    }
    fn rollback(&self) -> Result<(), StoreError> {
        self.note("rollback", "");
        self.inner.rollback()
    }
}
