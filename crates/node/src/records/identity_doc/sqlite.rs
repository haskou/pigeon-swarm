// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `IdentityDoc` store: one row per account, every
//! write one `BEGIN IMMEDIATE` transaction.
//!
//! Why `IMMEDIATE`: the row is read, decided on and rewritten. The write lock
//! is taken before the read, so the floor and the pinned key the decision used
//! are the ones that get replaced (ADR 0014 section 2.5 step 6).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, TransactionBehavior};

use super::{IdentityDocStore, account_of, peek};
use crate::records::RecordStoreError;
use crate::records::bundle;
use crate::records::device_list::{self, AccountKeyLookup};
use crate::records::versioned::{
    self, FloorVerdict, RecordPublishOutcome, RecordTable, check_floor, open_database,
};
use crate::store::lock;

/// How many accounts' verified keys are kept in memory. A performance bound,
/// not a rule: when it is reached the cache is emptied and a lookup verifies
/// the stored document again. A key is 2 KiB, so this is about 8 MiB.
const KEY_CACHE_ENTRIES: usize = 4096;

/// The node's `IdentityDoc` store on a `SQLite` file, and the
/// [`AccountKeyLookup`] of the other record stores.
///
/// **The key cache is per handle, so exactly one handle of this store may exist
/// per database file per process, and no other process may write the file.**
/// An account removed through another handle (or another process) does not clear
/// this handle's cache: a re-created account with a new ML-DSA key would then be
/// checked against the old pinned key, and the other record stores would verify
/// against keys of a removed account. Share one `Arc` of the store with the
/// `DeviceList` and `Profile` stores. (Tests open a second handle only to model a
/// restart, never alongside a live one that removes accounts.)
pub struct SqliteIdentityDocStore {
    connection: Mutex<Connection>,
    /// Keys verified from the stored documents. Always taken **after** the
    /// connection when both are needed, and every change of the cache is made
    /// while the connection is held, so the cache never outlives a removal.
    verified_keys: Mutex<HashMap<[u8; ACCOUNT_ID_BYTES], AccountKeys>>,
}

impl std::fmt::Debug for SqliteIdentityDocStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteIdentityDocStore")
            .finish_non_exhaustive()
    }
}

impl SqliteIdentityDocStore {
    /// Opens (and creates, if needed) the store in the database at `path`,
    /// the file the `DeviceList` and `Profile` stores use.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(path: &Path) -> Result<Self, RecordStoreError> {
        Ok(Self {
            connection: Mutex::new(open_database(path)?),
            verified_keys: Mutex::new(HashMap::new()),
        })
    }

    /// The keys of the stored document of `account_id`, through `connection`.
    /// A stored document is verified once and then served from memory; a
    /// document that does not verify is an error, never "no keys".
    fn keys_in(
        &self,
        connection: &Connection,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        if let Some(keys) = lock(&self.verified_keys).get(account_id) {
            return Ok(Some(keys.clone()));
        }
        let Some(stored) = versioned::read(connection, RecordTable::IdentityDoc, account_id, peek)?
        else {
            return Ok(None);
        };
        let account = account_of(&stored.record).map_err(|_| RecordStoreError::CorruptRecord)?;
        if account.as_bytes() != account_id {
            return Err(RecordStoreError::CorruptRecord);
        }
        let verified = VerifiedIdentityDoc::verify(&stored.record, &account, None, None)
            .map_err(|_| RecordStoreError::CorruptRecord)?;
        self.remember(verified.keys().clone());
        Ok(Some(verified.keys().clone()))
    }

    fn remember(&self, keys: AccountKeys) {
        let mut cache = lock(&self.verified_keys);
        if cache.len() >= KEY_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(*keys.account_id().as_bytes(), keys);
    }
}

impl AccountKeyLookup for SqliteIdentityDocStore {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        if let Some(keys) = lock(&self.verified_keys).get(account_id) {
            return Ok(Some(keys.clone()));
        }
        let connection = lock(&self.connection);
        self.keys_in(&connection, account_id)
    }
}

impl IdentityDocStore for SqliteIdentityDocStore {
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        let mut connection = lock(&self.connection);
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = versioned::read(
            &transaction,
            RecordTable::IdentityDoc,
            &header.account_id,
            peek,
        )?;
        let format = match check_floor(stored.as_ref(), record, header) {
            FloorVerdict::Settled(outcome) => return Ok(outcome),
            FloorVerdict::Above(format) => format,
        };
        // The pinned key is that of the stored document, verified (or served
        // from the cache of an earlier verification).
        let pinned = match stored {
            Some(_) => self.keys_in(&transaction, &header.account_id)?,
            None => None,
        };
        let account = match account_of(record) {
            Ok(account) => account,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        let verified = match VerifiedIdentityDoc::verify(
            record,
            &account,
            pinned.as_ref().map(AccountKeys::identity_pq_public_key),
            None,
        ) {
            Ok(verified) => verified,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        versioned::write(
            &transaction,
            RecordTable::IdentityDoc,
            &header.account_id,
            record,
            format,
        )?;
        transaction.commit()?;
        self.remember(verified.keys().clone());
        Ok(RecordPublishOutcome::Accepted {
            version: verified.version(),
        })
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        versioned::fetch(
            &lock(&self.connection),
            RecordTable::IdentityDoc,
            account_id,
        )
    }

    fn remove_account(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, RecordStoreError> {
        let mut connection = lock(&self.connection);
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The records that depend on the document go first and in the same
        // transaction: a failure of any delete keeps all of them.
        bundle::delete_account(&transaction, account_id)?;
        device_list::delete_row(&transaction, account_id)?;
        versioned::delete(&transaction, RecordTable::Profile, account_id)?;
        let removed = versioned::delete(&transaction, RecordTable::IdentityDoc, account_id)?;
        transaction.commit()?;
        lock(&self.verified_keys).remove(account_id);
        Ok(removed)
    }
}
