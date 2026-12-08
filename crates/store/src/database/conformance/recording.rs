// SPDX-License-Identifier: AGPL-3.0-only
//! A backend that logs each operation it forwards, so a case of the suite sees
//! the order of the calls `Database` makes.

use std::sync::{Arc, Mutex, PoisonError};

use crate::database::{RawHead, RawRow, RecordBackend, SetScan};
use crate::error::StoreError;

/// A backend that logs the name of every operation it forwards.
pub(crate) struct Recording {
    pub(crate) inner: Box<dyn RecordBackend>,
    pub(crate) log: Arc<Mutex<Vec<&'static str>>>,
}

impl Recording {
    fn note(&self, operation: &'static str) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(operation);
    }
}

impl RecordBackend for Recording {
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError> {
        self.note("read_row");
        self.inner.read_row(name)
    }
    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError> {
        self.note("rows_in_range");
        self.inner.rows_in_range(first, end)
    }
    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.note("names_with_prefix");
        self.inner.names_with_prefix(prefix)
    }
    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.note("sum_value_lengths");
        self.inner.sum_value_lengths(first, end)
    }
    fn scan_set(&self) -> Result<SetScan, StoreError> {
        self.note("scan_set");
        self.inner.scan_set()
    }
    fn read_head(&self) -> Result<RawHead, StoreError> {
        self.note("read_head");
        self.inner.read_head()
    }
    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        self.note("write_row");
        self.inner.write_row(name, row)
    }
    fn remove_row(&self, name: &str) -> Result<bool, StoreError> {
        self.note("remove_row");
        self.inner.remove_row(name)
    }
    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        self.note("remove_range");
        self.inner.remove_range(first, end)
    }
    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        self.note("write_head");
        self.inner.write_head(head)
    }
    fn begin(&self) -> Result<(), StoreError> {
        self.note("begin");
        self.inner.begin()
    }
    fn commit(&self) -> Result<(), StoreError> {
        self.note("commit");
        self.inner.commit()
    }
    fn rollback(&self) -> Result<(), StoreError> {
        self.note("rollback");
        self.inner.rollback()
    }
}
