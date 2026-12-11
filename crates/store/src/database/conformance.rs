// SPDX-License-Identifier: AGPL-3.0-only
//! The conformance suite of the record backend (ADR 0028 section 2.1) and the
//! in-memory test backend it also runs against.
//!
//! The suite drives a backend through [`Database`] and through its thirteen
//! operations: the operations themselves (range bounds, compare-and-swap
//! inside `begin`, all-or-nothing commits of rows and head, reads that see
//! their own transaction), rule 1 (the reserved names, refused above any
//! backend) and the two layers of rule 2 that a backend can be put to: rows
//! and heads planted below the tags (layer 2) and a container that failed its
//! authentication (layer 1). Rule 7 is held by the error type; rules 3 to 6
//! are claims about the medium, held by the review of each adapter. The page
//! cases of `SQLCipher` (an older leaf, an overflow page, a freelist trunk,
//! `quick_check`) stay tests of that backend.
//!
//! The module exists under `cfg(test)` of this crate only: the store has no
//! `test-support` feature, so a product build has none of it. The change that
//! adds a second backend crate decides its access to the suite (ADR 0028
//! section 2.1).

use std::panic::{AssertUnwindSafe, catch_unwind};

use pigeon_crypto::local_protection::database_key::DatabaseKey;

use super::{RawHead, RawRow, RecordBackend, Tables};
use crate::error::StoreError;

pub use self::memory::MemoryStore;

mod memory;
pub(crate) mod recording;
mod suite;

mod tests;

/// One store of the backend under test, which hands out handles on it and
/// changes it below the tags. Every handle of one store sees the same rows.
pub trait Planting {
    /// A new handle on the store: [`Tables::Create`] makes the store (once),
    /// [`Tables::Require`] opens the made store.
    ///
    /// # Errors
    ///
    /// The backend's own classes; the store is not made yet
    /// ([`Tables::Require`]) or is made already ([`Tables::Create`]).
    fn handle(&self, tables: Tables) -> Result<Box<dyn RecordBackend>, StoreError>;

    /// Makes the container fail its authentication from now on, as a page of
    /// `SQLCipher` that fails its HMAC does: every later handle gets
    /// [`StoreError::ContainerAuthentication`] and no value from an operation
    /// that reads the failed part. A backend with no container of its own
    /// injects the error.
    fn fail_container(&self);

    /// Stores `row` under `name` as it is, with no tag and no head change.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn plant_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        self.handle(Tables::Require)?.write_row(name, row)
    }

    /// Stores `head` as it is.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn plant_head(&self, head: &RawHead) -> Result<(), StoreError> {
        self.handle(Tables::Require)?.write_head(head)
    }

    /// Removes the row `name` with no head change.
    ///
    /// # Errors
    ///
    /// The backend's own classes.
    fn remove_raw(&self, name: &str) -> Result<(), StoreError> {
        self.handle(Tables::Require)?.remove_row(name).map(drop)
    }
}

/// Runs every case of the suite, each on a new store from `make`, with the
/// database key `key`.
///
/// # Panics
///
/// Once, after every case ran, naming each case that failed.
pub fn run_all<'store>(make: &dyn Fn() -> Box<dyn Planting + 'store>, key: &DatabaseKey) {
    let failed = failing_cases(make, key);
    assert!(failed.is_empty(), "conformance cases failed: {failed:?}");
}

/// The names of the cases that fail on stores from `make`, in the order of
/// the suite; empty for a backend that conforms. A case reports its failure
/// by a panic, which is caught here, so every case runs.
#[must_use]
pub fn failing_cases<'store>(
    make: &dyn Fn() -> Box<dyn Planting + 'store>,
    key: &DatabaseKey,
) -> Vec<&'static str> {
    suite::CASES
        .iter()
        .filter(|(_, case)| {
            let store = make();
            catch_unwind(AssertUnwindSafe(|| case(store.as_ref(), key))).is_err()
        })
        .map(|(name, _)| *name)
        .collect()
}
