// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `Profile` store: one row per account, a write
//! decided outside the locks and stored in one `BEGIN IMMEDIATE` transaction
//! (see [`write_path`](crate::records::write_path)).

use std::path::Path;
use std::sync::Arc;

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::profile::VerifiedProfile;
use pigeon_crypto::signature_gate::{Slot, VerificationGate};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, Transaction};

use super::{ProfileStore, peek};
use crate::records::RecordStoreError;
use crate::records::database::RecordDatabase;
use crate::records::device_list::AccountKeyLookup;
use crate::records::identity_doc::{KeyCheck, check_keys};
use crate::records::verification_gate::refused_or_busy;
use crate::records::versioned::{
    self, FloorVerdict, Header, RecordPublishOutcome, RecordTable, StoredRecord, check_floor,
};
use crate::records::write_path::{self, Decided, Publication};

/// The node's `Profile` store on a `SQLite` file.
pub struct SqliteProfileStore {
    keys: Arc<dyn AccountKeyLookup>,
    /// The node's one verification gate, shared by every record store.
    gate: Arc<VerificationGate>,
    database: RecordDatabase,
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
    /// stored `IdentityDoc`s and `gate` is the node's one verification gate
    /// (`DirectoryStores::open_for`).
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(
        path: &Path,
        keys: Arc<dyn AccountKeyLookup>,
        gate: Arc<VerificationGate>,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            keys,
            gate,
            database: RecordDatabase::open(path)?,
        })
    }
}

impl ProfileStore for SqliteProfileStore {
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        // One slot for the whole request: a cold lookup of the keys and the
        // signature check share one permit.
        let mut slot = self.gate.slot();
        // Before the lock: see `AccountKeyLookup`. The write path re-checks the
        // keys inside the transaction.
        let Some(keys) = self.keys.account_keys(&header.account_id, &mut slot)? else {
            return Ok(RecordPublishOutcome::UnknownAccount);
        };
        let publication = ProfilePublication {
            record,
            header,
            keys: &keys,
        };
        write_path::publish(&self.database, &publication, &mut slot)
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        versioned::fetch(&self.database.reader(), RecordTable::Profile, account_id)
    }
}

/// A decision to store: the format and the version it answers.
#[derive(Debug)]
struct Pending {
    format: crate::records::device_list::RecordFormat,
    version: u64,
}

/// One received profile, for the account of `keys`.
struct ProfilePublication<'received> {
    record: &'received [u8],
    header: Header,
    keys: &'received AccountKeys,
}

impl Publication for ProfilePublication<'_> {
    type Row = Option<StoredRecord>;
    type Change = Pending;
    type Answer = RecordPublishOutcome;

    fn read(&self, connection: &Connection) -> Result<Self::Row, RecordStoreError> {
        versioned::read(
            connection,
            RecordTable::Profile,
            &self.header.account_id,
            peek,
        )
    }

    fn decide(
        &self,
        row: &Self::Row,
        slot: &mut Slot<'_>,
    ) -> Result<Decided<Pending, RecordPublishOutcome>, RecordStoreError> {
        let format = match check_floor(row.as_ref(), self.record, self.header) {
            FloorVerdict::Settled(outcome) => return Ok(Decided::Answer(outcome)),
            FloorVerdict::Above(format) => format,
        };
        let floor = row.as_ref().map(|stored| stored.floor);
        Ok(
            match VerifiedProfile::verify_gated(self.record, self.keys, floor, slot) {
                Ok(verified) => Decided::Write(Pending {
                    format,
                    version: verified.version(),
                }),
                Err(gated) => {
                    Decided::Answer(RecordPublishOutcome::Invalid(refused_or_busy(gated)?))
                }
            },
        )
    }

    fn guard(
        &self,
        connection: &Connection,
    ) -> Result<Option<RecordPublishOutcome>, RecordStoreError> {
        Ok(match check_keys(connection, self.keys)? {
            KeyCheck::Current => None,
            KeyCheck::AccountRemoved => Some(RecordPublishOutcome::UnknownAccount),
            KeyCheck::KeysReplaced => {
                Some(RecordPublishOutcome::Invalid(RecordError::PinnedKeyChanged))
            }
        })
    }

    fn store(
        &self,
        transaction: &Transaction<'_>,
        _row: &Self::Row,
        pending: &Pending,
    ) -> Result<RecordPublishOutcome, RecordStoreError> {
        versioned::write(
            transaction,
            RecordTable::Profile,
            &self.header.account_id,
            self.record,
            pending.format,
        )?;
        Ok(RecordPublishOutcome::Accepted {
            version: pending.version,
        })
    }

    fn missing_account(&self) -> Option<RecordPublishOutcome> {
        Some(RecordPublishOutcome::UnknownAccount)
    }
}
