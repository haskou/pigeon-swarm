// SPDX-License-Identifier: AGPL-3.0-only
//! The one product backend of the store: the `SQLCipher` backend of
//! `pigeon-sqlcipher`, which holds every SQL statement, the schema, the fixed
//! policy and the two openers (ADR 0028 section 2.1). This module forwards each
//! operation of [`RecordBackend`] to it and turns each failure into its
//! [`StoreError`] class; this crate names no `SQLite` item.

use pigeon_sqlcipher::{RawHead, RawRow, SetScan, SqlCipherBackend};

use super::backend::RecordBackend;
use crate::error::StoreError;

#[cfg(test)]
mod planting;
#[cfg(test)]
mod tests;

impl RecordBackend for SqlCipherBackend {
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError> {
        Ok(Self::read_row(self, name)?)
    }

    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError> {
        Ok(Self::rows_in_range(self, first, end)?)
    }

    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        Ok(Self::names_with_prefix(self, prefix)?)
    }

    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        Ok(Self::sum_value_lengths(self, first, end)?)
    }

    fn scan_set(&self) -> Result<SetScan, StoreError> {
        Ok(Self::scan_set(self)?)
    }

    fn read_head(&self) -> Result<RawHead, StoreError> {
        Ok(Self::read_head(self)?)
    }

    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        Ok(Self::write_row(self, name, row)?)
    }

    fn remove_row(&self, name: &str) -> Result<bool, StoreError> {
        Ok(Self::remove_row(self, name)?)
    }

    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        Ok(Self::remove_range(self, first, end)?)
    }

    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        Ok(Self::write_head(self, head)?)
    }

    fn begin(&self) -> Result<(), StoreError> {
        Ok(Self::begin(self)?)
    }

    fn commit(&self) -> Result<(), StoreError> {
        Ok(Self::commit(self)?)
    }

    fn rollback(&self) -> Result<(), StoreError> {
        Ok(Self::rollback(self)?)
    }
}
