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
//! writes the row and the head; the caller runs it inside the one `IMMEDIATE`
//! transaction of the change, so the row and the head commit together.

use pigeon_crypto::local_protection::record_tag::{RecordKeys, RecordTag};
use rusqlite::{Connection, OptionalExtension as _};
use zeroize::Zeroizing;

use super::authenticated;
use super::record_set::{read_head, sql_integer, write_head};
use crate::error::StoreError;

/// The statement of [`Rows::delete_name_range`]. `name` is the primary key of
/// `records` with the default `BINARY` collation, so both bounds compare bytes
/// and the statement walks the index between them; a `LIKE` or a `substr`
/// would scan the table (ADR 0011 section 2.6).
pub(super) const DELETE_NAME_RANGE: &str = "DELETE FROM records WHERE name >= ?1 AND name < ?2";

/// The statement of every read of one row: a lookup of `name` in the
/// primary-key b-tree of `records`.
pub(super) const READ: &str = "SELECT seq, tag, value FROM records WHERE name = ?1";

/// The rows of one database: its connection and its record keys. A change
/// through it is only made inside a transaction ([`super::Transaction`]); the
/// [`super::Database`] builds one outside a transaction for its reads alone.
pub(super) struct Rows<'database> {
    pub(super) connection: &'database Connection,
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

    /// Removes the row `name`; `true` when a row was there.
    pub(super) fn delete(&self, name: &str) -> Result<bool, StoreError> {
        let Some(old) = self.read(name)? else {
            return Ok(false);
        };
        let removed = self
            .connection
            .execute("DELETE FROM records WHERE name = ?1", [name])
            .map_err(StoreError::from);
        authenticated(self.connection, removed)?;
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
    pub(super) fn delete_name_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        let tags = self.range_tags(first, end)?;
        let removed = self
            .connection
            .execute(DELETE_NAME_RANGE, [first, end])
            .map_err(StoreError::from);
        let removed = authenticated(self.connection, removed)?;
        self.remove_from_head(&tags)?;
        Ok(removed)
    }

    /// The row `name`, checked against its tag.
    fn read(&self, name: &str) -> Result<Option<StoredRow>, StoreError> {
        let row = self
            .connection
            .query_row(READ, [name], |row| {
                let value = Zeroizing::new(row.get::<_, Vec<u8>>(2)?);
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?, value))
            })
            .optional()
            .map_err(StoreError::from);
        authenticated(self.connection, row)?
            .map(|(sequence, tag, value)| self.verified(name, sequence, &tag, value))
            .transpose()
    }

    /// The tags of the rows between `first` and `end`, each row checked.
    fn range_tags(&self, first: &str, end: &str) -> Result<Vec<RecordTag>, StoreError> {
        let rows = self
            .connection
            .prepare("SELECT name, seq, tag, value FROM records WHERE name >= ?1 AND name < ?2")
            .and_then(|mut statement| {
                statement
                    .query_map([first, end], |row| {
                        let value = Zeroizing::new(row.get::<_, Vec<u8>>(3)?);
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get(2)?,
                            value,
                        ))
                    })?
                    .collect::<Result<Vec<(String, i64, Vec<u8>, _)>, _>>()
            })
            .map_err(StoreError::from);
        authenticated(self.connection, rows)?
            .into_iter()
            .map(|(name, sequence, tag, value)| {
                Ok(self.verified(&name, sequence, &tag, value)?.tag)
            })
            .collect()
    }

    /// The row as read, once its sequence number and tag verified.
    fn verified(
        &self,
        name: &str,
        sequence: i64,
        tag: &[u8],
        value: Zeroizing<Vec<u8>>,
    ) -> Result<StoredRow, StoreError> {
        // A negative sequence number, a tag of another length and a tag that
        // does not verify are one refusal: none of them is a row the store wrote.
        let sequence = u64::try_from(sequence).map_err(|_| StoreError::RecordAuthentication)?;
        let tag = RecordTag::from_bytes(tag).map_err(|_| StoreError::RecordAuthentication)?;
        self.keys
            .verify(name, sequence, &value, &tag)
            .map_err(|_| StoreError::RecordAuthentication)?;
        Ok(StoredRow { tag, value })
    }

    /// Writes the row `name` with the next sequence number and carries the
    /// change into the head: the element of `old` (the tag of the row it
    /// replaces) out, the one of the new tag in.
    fn write(&self, name: &str, old: Option<&RecordTag>, value: &[u8]) -> Result<(), StoreError> {
        let mut head = authenticated(self.connection, read_head(self.connection))?;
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
        let written = self
            .connection
            .execute(
                "INSERT INTO records (name, seq, tag, value) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(name) DO UPDATE SET seq = excluded.seq, tag = excluded.tag, value = excluded.value",
                (name, sql_integer(sequence)?, tag.to_bytes(), value),
            )
            .map(drop)
            .map_err(StoreError::from);
        authenticated(self.connection, written)?;
        authenticated(self.connection, write_head(self.connection, &head))
    }

    /// Takes the elements of the removed rows' `tags` out of the head.
    fn remove_from_head(&self, tags: &[RecordTag]) -> Result<(), StoreError> {
        let mut head = authenticated(self.connection, read_head(self.connection))?;
        for tag in tags {
            self.keys.remove(&mut head.sum, tag)?;
        }
        authenticated(self.connection, write_head(self.connection, &head))
    }
}

#[cfg(test)]
mod tests;
