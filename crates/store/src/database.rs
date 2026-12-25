// SPDX-License-Identifier: AGPL-3.0-only
//! The profile database: a handle over a record backend that keeps the record
//! tags, the record-set sum, the reserved names and the format record above
//! it, once for every backend (ADR 0028 section 2.1, ADR 0002 section 2.12).
//!
//! [`RecordBackend`] is the port, thirteen operations over rows and one head;
//! the `SQLCipher` backend of `pigeon-sqlcipher` is its one implementation,
//! with the policy of spec section 3.3 and ADR 0002 section 2.11.1 (module
//! `sqlcipher` forwards to it). Every row carries its own tag
//! ([`StoreError::RecordAuthentication`], module `rows`) and the store a keyed
//! sum of them ([`StoreError::RecordSetAuthentication`], module
//! `record_set`); the record keys come from the database key and never reach
//! a backend. Order on every open: the backend's connect, the record-set
//! check, the format record. The set of backends is closed: a product caller
//! opens a profile through [`Database::create`] and [`Database::open`].

use std::path::Path;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::local_protection::record_tag::RecordKeys;
use pigeon_platform::key_files::create_new_private;
use pigeon_sqlcipher::SqlCipherBackend;
use zeroize::Zeroizing;

use self::reserved::Access;
use self::rows::Rows;
use crate::error::StoreError;

mod backend;
#[cfg(test)]
pub(crate) mod conformance;
mod profile_format;
mod record_set;
mod reserved;
mod rows;
mod sqlcipher;
mod transaction;

#[cfg(test)]
mod tests;

pub use self::backend::{RawHead, RawRow, RecordBackend, SetScan, TAG_LEN};
pub(crate) use self::transaction::RawRecords;
pub use self::transaction::Transaction;
/// What an open does with the store: a creation makes it and writes the head
/// of the empty set, an open requires it and checks it.
pub(crate) use pigeon_sqlcipher::Tables;

/// An open database: its backend and the record keys of its rows (derived
/// from the database key at the open, dropped with it).
pub struct Database {
    backend: Box<dyn RecordBackend>,
    keys: RecordKeys,
}

// A `Database` moves to the thread that uses it; it is not shared.
const _: fn() = || {
    const fn moves_between_threads<T: Send>() {}
    moves_between_threads::<Database>();
};

impl Database {
    /// Creates the database file of a test, as [`Database::create`]: the bare
    /// database of a unit test of one table, which no profile reopens. It exists
    /// for the tests of other crates and is absent from a product build.
    ///
    /// # Errors
    ///
    /// As [`Database::create`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_for_tests(path: &Path, key: &DatabaseKey) -> Result<Self, StoreError> {
        Self::create(path, key)
    }

    /// Creates the database file of a new profile.
    ///
    /// # Errors
    ///
    /// [`StoreError::StorageMissingOrPresent`] when the file already exists, and the
    /// errors of [`Database::open`]; after such an error the new, empty file
    /// is removed again.
    pub fn create(path: &Path, key: &DatabaseKey) -> Result<Self, StoreError> {
        // Exclusive create (`O_EXCL`), not check-then-act: a second creator
        // fails here instead of keying someone else's file. An empty file is
        // an empty database for SQLite.
        // Owner-only (0600 on unix), like the key files next to it: defence in
        // depth for a database whose key an attacker cannot get (ADR 0008
        // section 2.10).
        let created = create_new_private(path).map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => StoreError::StorageMissingOrPresent,
            _ => StoreError::from(error),
        })?;
        let opened = SqlCipherBackend::connect(path, key, Tables::Create)
            .map_err(StoreError::from)
            .and_then(|backend| Self::with_backend(Box::new(backend), key, Tables::Create));
        match opened {
            Ok(database) => {
                // Closing this handle releases no lock of the connection: the
                // journal mode is `delete`, so none is held between statements.
                drop(created.into_file());
                Ok(database)
            }
            Err(error) => {
                // The file is the one created just above and holds no data
                // yet: remove it so that a retry of the creation can work. Its
                // own removal error must not hide the open error.
                let _ = created.discard();
                Err(error)
            }
        }
    }

    /// Opens the database of an existing profile.
    ///
    /// # Errors
    ///
    /// [`StoreError::StorageMissingOrPresent`] when the file is missing,
    /// [`StoreError::KeyRefused`], [`StoreError::NoEncryption`],
    /// [`StoreError::BackendPolicyNotApplied`], [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], and
    /// [`StoreError::RecordSetAuthentication`] when the file lacks a table or
    /// its head, when its pages fail `PRAGMA quick_check`, when the tags of
    /// its rows do not sum to its head, or when its rows are not in strictly
    /// increasing name order (some of its pages come from an older copy of
    /// the file), and [`StoreError::ProfileFormat`] when it has no format
    /// record or one this build does not write (nothing is migrated).
    pub fn open(path: &Path, key: &DatabaseKey) -> Result<Self, StoreError> {
        if !path.is_file() {
            return Err(StoreError::StorageMissingOrPresent);
        }
        let backend = SqlCipherBackend::connect(path, key, Tables::Require)?;
        Self::with_backend(Box::new(backend), key, Tables::Require)
    }

    /// The database over `backend`, the one constructor that takes a backend
    /// (ADR 0028 section 2.1): it derives the record keys from `key` and gives
    /// the key to no backend. [`Tables::Create`] writes the head of the empty
    /// set, checks the record set and writes the format record;
    /// [`Tables::Require`] checks the record set and requires the format
    /// record. Crate-private: the set of backends is closed, and no caller
    /// outside this crate can name it (ADR 0028 section 2.1).
    ///
    /// # Errors
    ///
    /// [`StoreError::Protection`] when the record keys cannot be derived, the
    /// errors of the backend, [`StoreError::RecordSetAuthentication`] when the
    /// record set does not check (a store that is not empty at a creation
    /// included), and [`StoreError::ProfileFormat`] as for [`Database::open`].
    pub(crate) fn with_backend(
        backend: Box<dyn RecordBackend>,
        key: &DatabaseKey,
        tables: Tables,
    ) -> Result<Self, StoreError> {
        let database = Self {
            backend,
            keys: key.record_keys()?,
        };
        match tables {
            Tables::Create => {
                database.transaction(|transaction| record_set::start(transaction.rows.backend))?;
                record_set::verify(database.backend.as_ref(), &database.keys)?;
                database.transaction(|transaction| profile_format::write(&transaction.rows))?;
            }
            Tables::Require => {
                record_set::verify(database.backend.as_ref(), &database.keys)?;
                profile_format::require(&database.rows())?;
            }
        }
        Ok(database)
    }

    /// The rows, for a read outside a transaction; every change goes through
    /// [`Database::transaction`].
    fn rows(&self) -> Rows<'_> {
        Rows {
            backend: self.backend.as_ref(),
            keys: &self.keys,
        }
    }

    /// Stores `value` under `name`, replacing an older value.
    ///
    /// # Errors
    ///
    /// [`StoreError::ReservedRecordName`] when only the module of its table writes `name`: the
    /// names are in `NAMESPACES` of `database/reserved.rs` (nothing is written),
    /// [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row it replaces does not match its tag (nothing is written).
    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        reserved::refuse(name, Access::Write)?;
        self.transaction(|transaction| transaction.rows.put(name, value))
    }

    /// Stores `value` under `name` only when no value is stored there yet.
    /// Returns `true` when this call inserted it and `false` when a value was
    /// already there (which is left untouched).
    ///
    /// One backend write transaction, which takes the write lock at once, so
    /// the check and the insert are atomic across handles and processes on the
    /// same store: of two callers racing on a missing name, exactly one gets
    /// `true` (on `SQLCipher` a busy writer waits for the driver's default busy
    /// timeout).
    ///
    /// # Errors
    ///
    /// [`StoreError::ReservedRecordName`] when only the module of its table writes `name`: the
    /// names are in `NAMESPACES` of `database/reserved.rs` (nothing is written),
    /// [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row already there does not match its tag.
    pub fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        reserved::refuse(name, Access::Write)?;
        self.transaction(|transaction| transaction.rows.put_if_absent(name, value))
    }

    /// Replaces the value under `name` by `value` only if the stored value is
    /// still exactly `expected`: a compare-and-swap. Returns `true` when this
    /// call replaced it and `false` when the name is missing or holds another
    /// value (which is left untouched).
    ///
    /// One backend write transaction, so the comparison and the write are
    /// atomic across handles and processes on the same store: of two callers
    /// that both read `expected`, exactly one gets `true`.
    ///
    /// # Errors
    ///
    /// [`StoreError::ReservedRecordName`] when only the module of its table writes `name`: the
    /// names are in `NAMESPACES` of `database/reserved.rs` (nothing is written),
    /// [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the stored row does not match its tag (nothing is written).
    pub fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        reserved::refuse(name, Access::Write)?;
        self.transaction(|transaction| transaction.rows.replace_if(name, expected, value))
    }

    /// The value under `name`, in a zeroizing buffer (records may be secrets),
    /// returned only after its tag verified.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag (nothing is returned).
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.rows().get(name)
    }

    /// The names of the records whose name starts with `prefix`, in name
    /// order. Names are not secret, and no tag is checked here: a caller reads
    /// a value through [`Database::get`], which checks it.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackendFault`], [`StoreError::ContainerAuthentication`].
    pub fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.backend.names_with_prefix(prefix)
    }

    /// Removes the value under `name` (overwritten with zeros on disk by
    /// `secure_delete`).
    ///
    /// # Errors
    ///
    /// [`StoreError::ReservedRecordName`] when only the module of its table removes `name`: the
    /// names are in `NAMESPACES` of `database/reserved.rs` (nothing is removed),
    /// [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag, [`StoreError::RecordSetAuthentication`] when the backend removed
    /// no row where one was read (nothing is removed either way).
    pub fn delete(&self, name: &str) -> Result<(), StoreError> {
        reserved::refuse(name, Access::Delete)?;
        <Self as RawRecords>::delete(self, name).map(drop)
    }
}

/// The bounds `(first, end)` of the names that start with `prefix`, as
/// `first <= name < end`: the one computation of the end of a name range.
/// `end` is the least string above every name that starts with `prefix`:
/// trailing U+10FFFF characters are dropped and the last remaining character
/// becomes the next scalar value (a prefix that ends in `.` ends in `/`). A
/// prefix with no such string (the empty one, or one made only of U+10FFFF)
/// gives an empty range, so a read, a sum or a delete over it touches nothing.
pub(crate) fn range_of_prefix(prefix: &str) -> (String, String) {
    let end = prefix_end(prefix).unwrap_or_else(|| prefix.to_owned());
    (prefix.to_owned(), end)
}

/// The first string after every string that starts with `prefix`: the prefix
/// with its last character replaced by the next one (a trailing largest
/// character is dropped first, and a surrogate gap is skipped). `None` when
/// every string from `prefix` on starts with it, which is only the empty prefix.
fn prefix_end(prefix: &str) -> Option<String> {
    let mut end = prefix.to_owned();
    while let Some(last) = end.pop() {
        if let Some(next) = (u32::from(last) + 1..=u32::from(char::MAX)).find_map(char::from_u32) {
            end.push(next);
            return Some(end);
        }
    }
    None
}

#[cfg(test)]
impl Database {
    /// The `SQLCipher` backend below a database this crate opened, for the
    /// tests that read pragmas or plant rows and pages.
    pub(super) fn sqlcipher(&self) -> &SqlCipherBackend {
        let backend: &dyn std::any::Any = self.backend.as_ref();
        backend
            .downcast_ref::<SqlCipherBackend>()
            .expect("a database of Database::create or Database::open")
    }
}
