// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` backend of `pigeon-store` (spec section 3.3, ADR 0002
//! section 2.11.1, ADR 0028 section 2.1): every SQL statement of the store,
//! its schema and its fixed policy, below the record backend trait that
//! `pigeon-store` keeps with the tags, the sum and the rules above it.
//!
//! [`SqlCipherBackend::connect`] is the one way to a connection. It opens the
//! file through the private module `limited`, whose two openers set the limit
//! of attached databases to 0 before any SQL text (spec section 3.15.7), so no
//! statement attaches, vacuums into or exports to another file. The public API
//! names no item of the `SQLite` driver: no connection, no statement, no
//! driver error, and no SQL text is taken from a caller.

mod backend;
mod checked;
mod error;
mod limited;
mod policy;
mod rows;

#[cfg(test)]
mod test_fixture;
#[cfg(any(test, feature = "test-support"))]
mod test_hooks;

pub use self::backend::{SqlCipherBackend, Tables};
pub use self::error::BackendError;
pub use self::rows::{RawHead, RawRow, SetScan, TAG_LEN};
#[cfg(any(test, feature = "test-support"))]
pub use self::test_hooks::{
    PAGE_SIZE, TestValue, UnkeyedConnection, failed_copy_for_a_test, open_unkeyed_for_a_test,
};
