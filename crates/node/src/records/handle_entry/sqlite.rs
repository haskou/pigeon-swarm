// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the handle store: a write decided outside the locks
//! and stored in one `BEGIN IMMEDIATE` transaction (see
//! [`write_path`](crate::records::write_path)), and reads on the read-only
//! connection.

use std::path::Path;
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_proto::directory::handle_limits::{HANDLE_INDEX_KEY_BYTES, HANDLES_PER_RESPONSE};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};
use rusqlite::{Transaction, TransactionBehavior};

use super::outcome::refused;
use super::publication::HandlePublication;
use super::rows::{self, SlotKey};
use super::write::{self, HandleChange};
use super::{
    HandleConfig, HandlePage, HandlePublish, HandlePublishOutcome, HandleStore, HandleStoreSetup,
};
use crate::records::RecordStoreError;
use crate::records::database::RecordDatabase;
use crate::records::identity_doc::IdentityAdmission;
use crate::records::write_path;
use crate::status::unix_now;

/// Whether `outcome` is a refusal that purging expired rows can undo: the places
/// and the bytes of expired records count until they are deleted.
const fn is_full_until_purged(outcome: &HandlePublishOutcome) -> bool {
    matches!(
        outcome,
        HandlePublishOutcome::IdentityLimitReached | HandlePublishOutcome::ShareFull
    )
}

/// The node's handle store on a `SQLite` file, the file of the other record
/// stores.
pub struct SqliteHandleStore {
    database: RecordDatabase,
    /// The node's one verification gate, shared by every record store.
    gate: Arc<VerificationGate>,
    /// Who may bring a new identity in; an account that the node does not know
    /// is an identity that enters through a handle record.
    pub(super) admission: IdentityAdmission,
    pub(super) config: HandleConfig,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SqliteHandleStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteHandleStore")
            .finish_non_exhaustive()
    }
}

impl SqliteHandleStore {
    /// Opens (and creates, if needed) the store in the database at `path`, the
    /// file of the other record stores. `gate` is the node's one verification
    /// gate (`DirectoryStores::open_for`); `admission` is the policy of the
    /// `IdentityDoc` store, which also decides which networks the node serves.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(
        path: &Path,
        admission: IdentityAdmission,
        setup: HandleStoreSetup,
        gate: Arc<VerificationGate>,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            database: RecordDatabase::open(path)?,
            gate,
            admission,
            config: setup.config,
            clock: setup.clock,
        })
    }

    /// Deletes a bounded number of expired rows in a transaction of its own, only
    /// when one exists. Returns whether it deleted.
    fn purge_expired(&self, now: u64) -> Result<bool, RecordStoreError> {
        let cutoff = rows::cutoff(now);
        if !rows::has_expired(&self.database.reader(), cutoff)? {
            return Ok(false);
        }
        let mut connection = self.database.writer();
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        write::apply(&transaction, HandleChange::Purge { cutoff })?;
        transaction.commit()?;
        Ok(true)
    }

    /// The records of `slot` for a read: a page of at most [`HANDLES_PER_RESPONSE`],
    /// with the cursor of the next when another record follows.
    fn read_page(
        &self,
        slot: &SlotKey<'_>,
        after: Option<&[u8; ACCOUNT_ID_BYTES]>,
    ) -> Result<HandlePage, RecordStoreError> {
        let cutoff = rows::cutoff(unix_now(&*self.clock));
        // One row past the page tells whether another page exists.
        let mut found = rows::page(
            &self.database.reader(),
            slot,
            after,
            cutoff,
            HANDLES_PER_RESPONSE + 1,
        )?;
        let more = found.len() > HANDLES_PER_RESPONSE;
        found.truncate(HANDLES_PER_RESPONSE);
        let next_after = if more {
            found.last().map(|row| row.account_id)
        } else {
            None
        };
        Ok(HandlePage {
            records: found.into_iter().map(|row| row.record).collect(),
            next_after,
            key_capacity: u32::try_from(self.config.limits().accounts_per_key(slot.kind).get())
                .unwrap_or(u32::MAX),
        })
    }
}

impl HandleStore for SqliteHandleStore {
    fn publish(
        &self,
        request: &HandlePublish<'_>,
    ) -> Result<HandlePublishOutcome, RecordStoreError> {
        let now = unix_now(&*self.clock);
        let publication = match HandlePublication::of(self, request, now) {
            Ok(publication) => publication,
            Err(error) => return Ok(refused(error)),
        };
        loop {
            let outcome = write_path::publish(&self.database, &publication, &mut self.gate.slot())?;
            // Expired rows count against the identity limit and the share until
            // they are purged: free what has expired, a batch at a time, and
            // decide again. Every round deletes a row, so it ends.
            if !is_full_until_purged(&outcome) || !self.purge_expired(now)? {
                return Ok(outcome);
            }
        }
    }

    fn lookup(
        &self,
        network_id: &NetworkId,
        index_key: &[u8; HANDLE_INDEX_KEY_BYTES],
    ) -> Result<HandlePage, RecordStoreError> {
        self.read_page(
            &SlotKey {
                network_id: network_id.as_bytes(),
                kind: IndexKind::FullHandle,
                index_key,
            },
            None,
        )
    }

    fn search(
        &self,
        network_id: &NetworkId,
        name_key: &[u8; HANDLE_INDEX_KEY_BYTES],
        after_account_id: Option<&[u8; ACCOUNT_ID_BYTES]>,
    ) -> Result<HandlePage, RecordStoreError> {
        self.read_page(
            &SlotKey {
                network_id: network_id.as_bytes(),
                kind: IndexKind::Name,
                index_key: name_key,
            },
            after_account_id,
        )
    }
}

/// Deletes every handle record of `account_id` inside the removal transaction
/// of the account (`IdentityDocStore::remove_account`).
pub(in crate::records) fn remove_account_records(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<(), RecordStoreError> {
    write::apply(transaction, HandleChange::RemoveAccount(account_id))
}
