// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `Profile` store: one row per account, every
//! write one `BEGIN IMMEDIATE` transaction (see the `IdentityDoc` adapter for
//! why).

use std::path::Path;
use std::sync::{Arc, Mutex};

use pigeon_crypto::identity_records::profile::VerifiedProfile;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, TransactionBehavior};

use super::{ProfileStore, peek};
use crate::records::RecordStoreError;
use crate::records::device_list::AccountKeyLookup;
use crate::records::versioned::{
    self, FloorVerdict, RecordPublishOutcome, RecordTable, check_floor, open_database,
};
use crate::store::lock;

/// The node's `Profile` store on a `SQLite` file.
pub struct SqliteProfileStore {
    keys: Arc<dyn AccountKeyLookup>,
    connection: Mutex<Connection>,
}

impl std::fmt::Debug for SqliteProfileStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteProfileStore")
            .finish_non_exhaustive()
    }
}

impl SqliteProfileStore {
    /// Opens (and creates, if needed) the store in the database at `path`,
    /// the file of the `IdentityDoc` store. `keys` supplies the keys of the
    /// stored `IdentityDoc`s.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(path: &Path, keys: Arc<dyn AccountKeyLookup>) -> Result<Self, RecordStoreError> {
        Ok(Self {
            keys,
            connection: Mutex::new(open_database(path)?),
        })
    }
}

impl ProfileStore for SqliteProfileStore {
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        // Before the lock: see `AccountKeyLookup`.
        let Some(keys) = self.keys.account_keys(&header.account_id)? else {
            return Ok(RecordPublishOutcome::UnknownAccount);
        };
        let mut connection = lock(&self.connection);
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = versioned::read(&transaction, RecordTable::Profile, &header.account_id, peek)?;
        let format = match check_floor(stored.as_ref(), record, header) {
            FloorVerdict::Settled(outcome) => return Ok(outcome),
            FloorVerdict::Above(format) => format,
        };
        let verified = match VerifiedProfile::verify(record, &keys, stored.map(|row| row.floor)) {
            Ok(verified) => verified,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        versioned::write(
            &transaction,
            RecordTable::Profile,
            &header.account_id,
            record,
            format,
        )?;
        transaction.commit()?;
        Ok(RecordPublishOutcome::Accepted {
            version: verified.version(),
        })
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        versioned::fetch(&lock(&self.connection), RecordTable::Profile, account_id)
    }
}
