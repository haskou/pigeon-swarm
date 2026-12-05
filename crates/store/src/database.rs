// SPDX-License-Identifier: AGPL-3.0-only
//! The profile database: a handle over a record backend that keeps the record
//! tags, the record-set sum, the reserved names and the format record above
//! it, once for every backend (ADR 0028 section 2.1, ADR 0002 section 2.12).
//!
//! [`RecordBackend`] is the port, thirteen operations over rows and one head;
//! `SQLCipher` is its one implementation (module `sqlcipher`, with its policy
//! of spec section 3.3, ADR 0006 section 2.3.1). Every row carries its own tag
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
use zeroize::Zeroizing;

use self::rows::Rows;
use self::sqlcipher::SqlCipherBackend;
use crate::error::StoreError;
use crate::history;
use crate::outbox;
use crate::sessions::refuse_reserved_name;

mod backend;
#[cfg(test)]
mod conformance;
mod profile_format;
mod record_set;
mod rows;
mod sqlcipher;
mod transaction;

#[cfg(test)]
mod attach_tests;

pub use self::backend::{RawHead, RawRow, RecordBackend, SetScan, TAG_LEN};
pub(crate) use self::transaction::RawRecords;
pub use self::transaction::Transaction;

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

/// What an open does with the store: a creation makes it and writes the head
/// of the empty set, an open requires it and checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tables {
    /// A new, empty store of a new profile.
    Create,
    /// The store of an existing profile.
    Require,
}

impl Database {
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
        create_new_private(path).map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => StoreError::StorageMissingOrPresent,
            _ => StoreError::from(error),
        })?;
        SqlCipherBackend::connect(path, key, Tables::Create)
            .and_then(|backend| Self::with_backend(Box::new(backend), key, Tables::Create))
            .inspect_err(|_| {
                // The file is the one created just above and holds no data
                // yet: remove it so that a retry of the creation can work. Its
                // own removal error must not hide the open error.
                #[expect(
                    clippy::disallowed_methods,
                    reason = "reviewed site: removes the empty file this call created when its first connect fails"
                )]
                let _ = std::fs::remove_file(path);
            })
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
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table, or [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// in the namespace of the chat history,
    /// or [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// in the namespace of the outbox (nothing is written), [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row it replaces does not match its tag (nothing is written).
    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        refuse_reserved_writer_name(name)?;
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
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table, or [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// in the namespace of the chat history,
    /// or [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// in the namespace of the outbox (nothing is written), [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row already there does not match its tag.
    pub fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        refuse_reserved_writer_name(name)?;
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
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table, or [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// in the namespace of the chat history,
    /// or [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// in the namespace of the outbox (nothing is written), [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the stored row does not match its tag (nothing is written).
    pub fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        refuse_reserved_writer_name(name)?;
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
    /// [`HistoryError::ReservedRecordName`](crate::error::HistoryError::ReservedRecordName)
    /// when `name` is in the namespace of the chat history (its rows go only
    /// together, with the conversation),
    /// or [`OutboxError::ReservedRecordName`](crate::error::OutboxError::ReservedRecordName)
    /// in the namespace of the outbox (its rows end only by the table of the
    /// outbox), [`StoreError::BackendFault`],
    /// [`StoreError::ContainerAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag, [`StoreError::RecordSetAuthentication`] when the backend removed
    /// no row where one was read (nothing is removed either way).
    pub fn delete(&self, name: &str) -> Result<(), StoreError> {
        refuse_reserved_deleter_name(name)?;
        <Self as RawRecords>::delete(self, name).map(drop)
    }
}

/// The refusal of every generic writer of [`Database`] and [`Transaction`]: the
/// namespace of the sessions table, the namespace of the chat history, the
/// namespace of the outbox and the name of the profile format record. Nothing
/// is written when it refuses.
fn refuse_reserved_writer_name(name: &str) -> Result<(), StoreError> {
    profile_format::refuse_format_name(name)?;
    refuse_reserved_name(name)?;
    history::refuse_reserved_name(name)?;
    outbox::refuse_reserved_name(name)
}

/// The refusal of every generic delete of [`Database`] and [`Transaction`]: the
/// name of the profile format record, the namespace of the chat history,
/// whose rows go only together, in `history::delete_conversation`, and the
/// namespace of the outbox, whose rows end only through its own module. The sessions
/// namespace stays deletable here: its module removes its rows through the
/// public delete. Nothing is removed when it refuses.
fn refuse_reserved_deleter_name(name: &str) -> Result<(), StoreError> {
    profile_format::refuse_format_name(name)?;
    history::refuse_reserved_name(name)?;
    outbox::refuse_reserved_name(name)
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

    /// The keyed connection of [`Database::sqlcipher`], with no check.
    pub(super) fn connection(&self) -> &rusqlite::Connection {
        self.sqlcipher().connection()
    }
}
