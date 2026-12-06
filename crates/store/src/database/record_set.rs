// SPDX-License-Identifier: AGPL-3.0-only
//! The head of the record set and the open check over it (ADR 0002 section
//! 2.12), above the record backend, once for every backend.
//!
//! A container authenticated page by page lets an older genuine page come
//! back at its own place (`SQLCipher` authenticates each page on its own). The
//! head holds the write counter `W` and the keyed sum `S` of the tags of every
//! record; each row change updates it in the same transaction, and every open
//! sums the tags again and refuses a store whose sum differs or whose rows are
//! not in strictly increasing name order
//! ([`StoreError::RecordSetAuthentication`]); the backend adds its own
//! container check to its scan (`PRAGMA quick_check` on `SQLCipher`). A
//! creation writes the head of the empty set; the first row after it is the
//! format record (module `profile_format`).

use pigeon_crypto::local_protection::record_tag::{RecordKeys, RecordSetSum, RecordTag};

use super::backend::{RawHead, RecordBackend, SetScan};
use crate::error::StoreError;

/// The head: the write counter `W` and the sum `S`.
pub(super) struct Head {
    /// The sequence number of the last row write; the next one takes `W + 1`.
    pub(super) writes: u64,
    /// The keyed sum over the tags of every row.
    pub(super) sum: RecordSetSum,
}

/// The head as stored. A sum the record keys do not read is
/// [`StoreError::RecordSetAuthentication`].
pub(super) fn read_head(backend: &dyn RecordBackend) -> Result<Head, StoreError> {
    let head = backend.read_head()?;
    Ok(Head {
        writes: head.writes,
        sum: RecordSetSum::from_bytes(&head.sum)
            .map_err(|_| StoreError::RecordSetAuthentication)?,
    })
}

/// Stores `head`, in the transaction of the row change.
pub(super) fn write_head(backend: &dyn RecordBackend, head: &Head) -> Result<(), StoreError> {
    backend.write_head(&RawHead {
        writes: head.writes,
        sum: head.sum.to_bytes(),
    })
}

/// Writes the head of the empty set, in the transaction of a creation: a
/// backend that already holds rows then fails the open check that follows.
pub(super) fn start(backend: &dyn RecordBackend) -> Result<(), StoreError> {
    backend.write_head(&RawHead::EMPTY)
}

/// Checks the record set at an open: the backend's scan, then [`check_set`]
/// on it.
pub(super) fn verify(backend: &dyn RecordBackend, keys: &RecordKeys) -> Result<(), StoreError> {
    check_set(&backend.scan_set()?, keys)
}

/// The row half of the open check: the names come in strictly increasing byte
/// order and the tags of every row sum to the head, compared in constant
/// time. A value is never read here: it is checked against its tag when it is
/// read.
///
/// The sum alone checks which rows the store holds, not where they sit: the
/// interior page of an older copy put back over current leaves that hold the
/// same rows in another layout keeps the sum, but a lookup then goes to the
/// wrong leaf and finds no row for a name that is there. A b-tree whose scan
/// gives strictly increasing keys is a search tree, so every lookup finds its
/// row.
pub(super) fn check_set(scan: &SetScan, keys: &RecordKeys) -> Result<(), StoreError> {
    let mut sum = RecordSetSum::EMPTY;
    let mut previous: Option<&[u8]> = None;
    for (name, tag) in &scan.rows {
        if !follows(name, previous) {
            return Err(StoreError::RecordSetAuthentication);
        }
        previous = Some(name);
        let tag = RecordTag::from_bytes(tag).map_err(|_| StoreError::RecordSetAuthentication)?;
        keys.add(&mut sum, &tag)?;
    }
    let head = RecordSetSum::from_bytes(&scan.head.sum)
        .map_err(|_| StoreError::RecordSetAuthentication)?;
    if sum.ct_eq(&head) {
        Ok(())
    } else {
        Err(StoreError::RecordSetAuthentication)
    }
}

/// Whether `name` may come after `previous` in the scan: strictly greater in
/// byte order, which is the `BINARY` collation of `name` (`memcmp`, then the
/// shorter first). The first name follows nothing.
fn follows(name: &[u8], previous: Option<&[u8]>) -> bool {
    previous.is_none_or(|previous| name > previous)
}

#[cfg(test)]
mod free_page_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod tests;
