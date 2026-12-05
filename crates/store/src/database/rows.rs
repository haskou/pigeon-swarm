// SPDX-License-Identifier: AGPL-3.0-only
//! The reads and the changes of the rows of `records`, each row checked
//! against its tag and each change carried into the head row (ADR 0002
//! section 2.12).
//!
//! A row is `(name, seq, tag, value)`, with `tag = T(name, seq, value)` under
//! the record tag key. Every read of a row, also the read of the old row before
//! a change, checks the tag and fails with [`StoreError::RecordAuthentication`]
//! when it does not verify; the value stays in a zeroizing buffer and is
//! returned only after the check. Every change takes the next sequence number
//! `W + 1` from the head, so no two writes of a database share a tag, removes
//! the element of the old tag from the sum, adds the one of the new tag and
//! writes the row and the head; the caller runs it inside the one write
//! transaction of the change, so the row and the head commit together. The
//! backend below stores the fields and checks none of them.

use pigeon_crypto::local_protection::record_tag::{RecordKeys, RecordTag};
use zeroize::Zeroizing;

use super::backend::{RawRow, RecordBackend};
use super::record_set::{read_head, write_head};
use crate::error::StoreError;

/// The rows of a name range: each name with its value, tag verified.
pub(super) type NamedRows = Vec<(String, Zeroizing<Vec<u8>>)>;

/// The rows of one database: its backend and its record keys. A change
/// through it is only made inside a transaction ([`super::Transaction`]); the
/// [`super::Database`] builds one outside a transaction for its reads alone.
pub(super) struct Rows<'database> {
    pub(super) backend: &'database dyn RecordBackend,
    pub(super) keys: &'database RecordKeys,
}

/// A row whose tag verified.
struct StoredRow {
    tag: RecordTag,
    value: Zeroizing<Vec<u8>>,
}

impl Rows<'_> {
    /// The value under `name`, after its tag verified.
    pub(super) fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        Ok(self.read(name)?.map(|row| row.value))
    }

    /// Stores `value` under `name`, replacing an older value.
    pub(super) fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        let old = self.read(name)?;
        self.write(name, old.as_ref().map(|row| &row.tag), value)
    }

    /// Stores `value` under `name` only when no row is there; `true` when it
    /// did. A row that is there is checked and left untouched.
    pub(super) fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        if self.read(name)?.is_some() {
            return Ok(false);
        }
        self.write(name, None, value)?;
        Ok(true)
    }

    /// Replaces the value under `name` by `value` only while it is still
    /// `expected`; `true` when it did.
    pub(super) fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        match self.read(name)? {
            Some(old) if old.value.as_slice() == expected => {
                self.write(name, Some(&old.tag), value)?;
                Ok(true)
            }
            Some(_) | None => Ok(false),
        }
    }

    /// Removes the row `name`; `true` when a row was there. A backend that
    /// finds no row to remove after this read is not the store whose head is
    /// carried: [`StoreError::RecordSetAuthentication`].
    pub(super) fn delete(&self, name: &str) -> Result<bool, StoreError> {
        let Some(old) = self.read(name)? else {
            return Ok(false);
        };
        if !self.backend.remove_row(name)? {
            return Err(StoreError::RecordSetAuthentication);
        }
        self.remove_from_head(&[old.tag])?;
        Ok(true)
    }

    /// Removes the row `name` only while the row `required` is there; both
    /// rows are checked.
    pub(super) fn delete_if_present(&self, name: &str, required: &str) -> Result<bool, StoreError> {
        if self.read(required)?.is_none() {
            return Ok(false);
        }
        self.delete(name)
    }

    /// Removes every row whose name is at or above `first` and below `end`, in
    /// byte order, after each of them was checked; returns how many were there.
    /// A backend that removes another count than it read is not the store
    /// whose head is carried: [`StoreError::RecordSetAuthentication`], and the
    /// transaction rolls back.
    pub(super) fn delete_name_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        let tags = self
            .backend
            .rows_in_range(first, end)?
            .into_iter()
            .map(|(name, row)| Ok(self.verified(&name, row)?.tag))
            .collect::<Result<Vec<_>, StoreError>>()?;
        let removed = self.backend.remove_range(first, end)?;
        if removed != tags.len() {
            return Err(StoreError::RecordSetAuthentication);
        }
        self.remove_from_head(&tags)?;
        Ok(removed)
    }

    /// Every row whose name is at or above `first` and below `end`, in byte
    /// order, as its name and its value, each after its tag verified. The width
    /// of the range is the caller's bound: the whole answer is held in memory.
    pub(super) fn read_name_range(&self, first: &str, end: &str) -> Result<NamedRows, StoreError> {
        self.backend
            .rows_in_range(first, end)?
            .into_iter()
            .map(|(name, row)| {
                let value = self.verified(&name, row)?.value;
                Ok((name, value))
            })
            .collect()
    }

    /// The names that start with `prefix`, in byte order, as this handle
    /// sees them (inside a transaction, with its own writes). Names only: no
    /// tag is checked, and the caller bounds the count.
    pub(super) fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.backend.names_with_prefix(prefix)
    }

    /// The sum of the stored value lengths of the rows from `first` up to, not
    /// including, `end`. A length, not a value: no tag is checked.
    pub(super) fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.backend.sum_value_lengths(first, end)
    }

    /// The row `name`, checked against its tag.
    fn read(&self, name: &str) -> Result<Option<StoredRow>, StoreError> {
        self.backend
            .read_row(name)?
            .map(|row| self.verified(name, row))
            .transpose()
    }

    /// The row as read, once its tag verified over the name, the sequence
    /// number and the value.
    fn verified(&self, name: &str, row: RawRow) -> Result<StoredRow, StoreError> {
        // A tag of another length and a tag that does not verify are one
        // refusal: neither is a row the store wrote.
        let tag = RecordTag::from_bytes(&row.tag).map_err(|_| StoreError::RecordAuthentication)?;
        self.keys
            .verify(name, row.seq, &row.value, &tag)
            .map_err(|_| StoreError::RecordAuthentication)?;
        Ok(StoredRow {
            tag,
            value: row.value,
        })
    }

    /// Writes the row `name` with the next sequence number and carries the
    /// change into the head: the element of `old` (the tag of the row it
    /// replaces) out, the one of the new tag in.
    fn write(&self, name: &str, old: Option<&RecordTag>, value: &[u8]) -> Result<(), StoreError> {
        let mut head = read_head(self.backend)?;
        let sequence = head
            .writes
            .checked_add(1)
            .ok_or(StoreError::RecordSetAuthentication)?;
        let tag = self.keys.tag(name, sequence, value)?;
        if let Some(old) = old {
            self.keys.remove(&mut head.sum, old)?;
        }
        self.keys.add(&mut head.sum, &tag)?;
        head.writes = sequence;
        let row = RawRow {
            seq: sequence,
            tag: tag.to_bytes(),
            value: Zeroizing::new(value.to_vec()),
        };
        self.backend.write_row(name, &row)?;
        write_head(self.backend, &head)
    }

    /// Takes the elements of the removed rows' `tags` out of the head.
    fn remove_from_head(&self, tags: &[RecordTag]) -> Result<(), StoreError> {
        let mut head = read_head(self.backend)?;
        for tag in tags {
            self.keys.remove(&mut head.sum, tag)?;
        }
        write_head(self.backend, &head)
    }
}

#[cfg(test)]
mod tests;
