// SPDX-License-Identifier: AGPL-3.0-only
//! The port of the store: the record backend, thirteen operations over rows
//! `(name, seq, tag, value)` and one head row (ADR 0028 section 2.1).
//!
//! A backend stores what [`super::Database`] hands it and interprets none of
//! it: it never computes or checks a tag, never holds the record keys and
//! checks no name. The tags, the sum of the head, the reserved names and the
//! format record are `Database`'s, once for every backend (ADR 0002 section
//! 2.12). Every operation outside a transaction is a transaction of its own;
//! inside one, a read sees the writes made before it. A stored value the
//! backend cannot represent as the types below is
//! [`StoreError::RecordAuthentication`] for a row and
//! [`StoreError::RecordSetAuthentication`] for the head or the scan.

use std::any::Any;

use zeroize::Zeroizing;

use crate::error::StoreError;

/// The width of a stored tag and of the sum of the head, in bytes.
pub const TAG_LEN: usize = 32;

/// One stored row: what the backend keeps under a name. The value stays in a
/// zeroizing buffer (records may be secrets); no `Debug`, `Display` or
/// serialization, so a row is never printed.
pub struct RawRow {
    /// The sequence number of the write that stored the row.
    pub seq: u64,
    /// The record tag over the name, the sequence number and the value.
    pub tag: [u8; TAG_LEN],
    /// The value.
    pub value: Zeroizing<Vec<u8>>,
}

/// The head row: the write counter and the keyed sum of the tags of every
/// row, both opaque to the backend.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawHead {
    /// The sequence number of the last row write.
    pub writes: u64,
    /// The keyed sum over the tags of every row.
    pub sum: [u8; TAG_LEN],
}

impl RawHead {
    /// The head of the empty record set: no write, the sum of no tag.
    pub const EMPTY: Self = Self {
        writes: 0,
        sum: [0; TAG_LEN],
    };
}

/// The open check's view of the store, read from one snapshot: the head and
/// the name and tag of every row in byte order of the name, never a value.
pub struct SetScan {
    /// The head row.
    pub head: RawHead,
    /// `(name, tag)` of every row, in the order the store keeps them.
    pub rows: Vec<(Vec<u8>, [u8; TAG_LEN])>,
}

/// The record key-value a [`super::Database`] is built on (ADR 0028 section
/// 2.1, the table of the thirteen operations). `Send`, so a `Database` moves
/// between threads; `Any`, so the tests of this crate reach the one product
/// backend below it. A backend that cannot meet the rules of that section is
/// not an implementation.
pub trait RecordBackend: Send + Any {
    /// The row `name`, or `None`.
    ///
    /// # Errors
    ///
    /// The backend's own classes (a container that failed its
    /// authentication, a fault), and [`StoreError::RecordAuthentication`] for
    /// a stored row it cannot represent.
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError>;

    /// The rows with `first <= name < end`, in byte order of the name, as a
    /// range on the key, never a scan of every row.
    ///
    /// # Errors
    ///
    /// As [`RecordBackend::read_row`].
    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError>;

    /// The names that start with `prefix`, in byte order. Names only.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError>;

    /// The sum of the value lengths, in bytes, of the rows with
    /// `first <= name < end`: a range on the key, read from the stored length
    /// of each value and never from a tally kept in memory, so two handles on
    /// one store agree. The empty range sums to 0.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError>;

    /// The head and the `(name, tag)` of every row, from one snapshot that a
    /// commit of another handle cannot split, plus the backend's own check of
    /// its container.
    ///
    /// # Errors
    ///
    /// The backend's own classes, and [`StoreError::RecordSetAuthentication`]
    /// for a container or a head that is not one committed state.
    fn scan_set(&self) -> Result<SetScan, StoreError>;

    /// The head.
    ///
    /// # Errors
    ///
    /// The backend's own classes, and [`StoreError::RecordSetAuthentication`]
    /// for a missing head or one it cannot represent.
    fn read_head(&self) -> Result<RawHead, StoreError>;

    /// Stores `row` under `name`, replacing a row that is there.
    ///
    /// # Errors
    ///
    /// The backend's own classes, and [`StoreError::RecordSetAuthentication`]
    /// for a sequence number it cannot store.
    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError>;

    /// Removes the row `name`, leaving no copy of its value; `true` when it
    /// was there.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn remove_row(&self, name: &str) -> Result<bool, StoreError>;

    /// Removes every row with `first <= name < end`, as a range on the key;
    /// returns how many it removed.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError>;

    /// Replaces the head.
    ///
    /// # Errors
    ///
    /// The backend's own classes, and [`StoreError::RecordSetAuthentication`]
    /// for a head it cannot store or a store without its head.
    fn write_head(&self, head: &RawHead) -> Result<(), StoreError>;

    /// Opens the one write transaction and takes the write lock at once, so no
    /// other writer can come between a read, a comparison and a write of it. A
    /// second `begin` before the end of the first fails.
    ///
    /// # Errors
    ///
    /// The backend's own classes (another writer holds the lock).
    fn begin(&self) -> Result<(), StoreError>;

    /// Ends the transaction: the rows and the head of it are stored together,
    /// durably, or none of them.
    ///
    /// # Errors
    ///
    /// The backend's own classes; nothing of the transaction is stored then.
    fn commit(&self) -> Result<(), StoreError>;

    /// Drops every write of the transaction; outside a transaction it does
    /// nothing.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn rollback(&self) -> Result<(), StoreError>;
}
