// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `IdentityDoc` store: one row per account, a write
//! decided outside the locks and stored in one `BEGIN IMMEDIATE` transaction
//! (see [`write_path`](crate::records::write_path)).
//!
//! Why `IMMEDIATE`: the row is read again and rewritten. The write lock is taken
//! before that read, so the row the decision used (floor and pinned key) is the
//! one that gets replaced, or the decision is made again (ADR 0014 section 2.5
//! step 6). The decision of one write is in [`publication`].

mod publication;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::directory::NodeGate;
use crate::networks::SetHealth;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::identity_doc::{VerifiedIdentityDoc, account_of_doc};
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Transaction, TransactionBehavior};

pub(in crate::records) use self::publication::{IdentityDocPublication, Pending};
use super::{IdentityAdmission, IdentityDocStore, NetworkAdmission, admitted, peek};
use crate::records::RecordStoreError;
use crate::records::bundle;
use crate::records::database::RecordDatabase;
use crate::records::delete_guard;
use crate::records::device_list::{self, AccountKeyLookup};
use crate::records::handle_entry;
use crate::records::members::{MemberLimits, Members, MembersError};
use crate::records::verification_gate::refused_or_busy;
use crate::records::versioned::{self, Header, RecordPublishOutcome, RecordTable, StoredRecord};
use crate::records::write_path;
use crate::store::lock;

/// How many accounts' verified keys are kept in memory. A performance bound,
/// not a rule: when it is reached the cache is emptied and a lookup verifies
/// the stored document again. A key is about 2.6 KiB (ML-DSA-87, 2 592
/// bytes), so this is about 11 MiB.
const KEY_CACHE_ENTRIES: usize = 4096;

/// The keys verified from the stored documents, and how many accounts were
/// removed so far. A lookup that read a document before a removal and verified
/// it after must not put the old keys back: it keeps its entry only if the
/// count did not move while it worked.
#[derive(Default)]
struct KeyCache {
    keys: HashMap<[u8; ACCOUNT_ID_BYTES], AccountKeys>,
    removals: u64,
}

/// The node's `IdentityDoc` store on a `SQLite` file, and the
/// [`AccountKeyLookup`] of the other record stores.
///
/// **The key cache is per handle, so exactly one handle of this store may exist
/// per database file per process.** An account removed through another handle does not
/// clear this handle's cache: a re-created account with a new ML-DSA key would then be
/// checked against the old pinned key, and the other record stores would verify
/// against keys of a removed account. Share one `Arc` of the store with the
/// `DeviceList` and `Profile` stores. The commands of the owner are the only other
/// process that writes the file ([`MemberRegister`](crate::records::MemberRegister)): the
/// node forgets the keys of each account they changed, within two seconds
/// (`MemberWatch`), and until then a write under old keys is refused inside its
/// transaction (`check_keys`).
///
/// A lookup is answered without the write lock, so it can still return the
/// keys of an account that is being removed; the stores that use them re-check
/// the account inside their write transaction (`check_keys`).
pub struct SqliteIdentityDocStore {
    database: Arc<RecordDatabase>,
    /// The node's one verification gate, shared by every record store.
    gate: NodeGate,
    /// Who may bring a first document in through a client.
    admission: NetworkAdmission,
    /// Taken for an instant, never while the database is read or written.
    verified_keys: Mutex<KeyCache>,
    /// The members of the network in memory, for the set of a private one.
    members: Option<Arc<Members>>,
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
    /// the file the `DeviceList` and `Profile` stores use. `gate` is the node's
    /// one verification gate (`DirectoryStores::open_for`).
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open(path: &Path, gate: NodeGate) -> Result<Self, RecordStoreError> {
        let closed = NetworkAdmission::public(IdentityAdmission::Closed);
        Self::open_with_admission(path, closed, gate)
    }

    /// As [`open`](Self::open), with the node's admission policy for the first
    /// documents that clients submit ([`IdentityDocStore::publish_from_client`]).
    /// [`open`](Self::open) is [`IdentityAdmission::Closed`]: a store opened
    /// without a policy takes nobody from a client.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
    pub fn open_with_admission(
        path: &Path,
        admission: NetworkAdmission,
        gate: NodeGate,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            database: Arc::new(RecordDatabase::open(path)?),
            gate,
            admission,
            verified_keys: Mutex::new(KeyCache::default()),
            members: None,
        })
    }

    /// The same store, with the members of its network in memory within `limits`: all
    /// of them are read here, and each again after every commit that may change it. A
    /// damage that a read meets is told to `health`.
    ///
    /// # Errors
    /// [`MembersError`] when the file cannot be read or holds too many accounts.
    pub(crate) fn with_members(
        mut self,
        limits: MemberLimits,
        health: SetHealth,
    ) -> Result<Self, MembersError> {
        let network = self.admission.network().clone();
        let members = Members::open(network, Arc::clone(&self.database), limits, health)?;
        self.members = Some(Arc::new(members));
        Ok(self)
    }

    /// Who may bring a first document in through a client.
    pub(crate) const fn admission(&self) -> &NetworkAdmission {
        &self.admission
    }

    /// The members in memory, when the store keeps them.
    pub(crate) fn members(&self) -> Option<Arc<Members>> {
        self.members.clone()
    }

    /// The database of this store, for tests that run a statement on the
    /// connection the store uses. Never part of
    /// the product API.
    #[cfg(test)]
    pub(in crate::records) fn database_for_tests(&self) -> &RecordDatabase {
        &self.database
    }

    /// `record`, whose header `peek` read, for a caller that judges the place of the
    /// account itself.
    pub(in crate::records) const fn publication<'received>(
        &'received self,
        record: &'received [u8],
        header: Header,
    ) -> IdentityDocPublication<'received> {
        IdentityDocPublication {
            store: self,
            record,
            header,
            admission: None,
        }
    }

    /// The keys of a stored document, verified through `slot`: the verification
    /// is a signature check, so it takes the permit of the request. A document
    /// that does not verify, or that is not the account's, is an error, never "no
    /// keys"; a full gate is [`RecordStoreError::VerificationsBusy`], never
    /// `CorruptRecord`.
    pub(in crate::records) fn verify_stored(
        stored: &StoredRecord,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        slot: &mut Slot<'_>,
    ) -> Result<AccountKeys, RecordStoreError> {
        let account =
            account_of_doc(&stored.record).map_err(|_| RecordStoreError::CorruptRecord)?;
        if account.as_bytes() != account_id {
            return Err(RecordStoreError::CorruptRecord);
        }
        match VerifiedIdentityDoc::verify_gated(&stored.record, &account, None, None, slot) {
            Ok(verified) => Ok(verified.keys().clone()),
            Err(gated) => Err(match refused_or_busy(gated) {
                Err(busy) => busy,
                Ok(_refusal) => RecordStoreError::CorruptRecord,
            }),
        }
    }

    /// Keeps `keys` in memory if `removals` is still the count of removals.
    fn remember(&self, keys: AccountKeys, removals: Option<u64>) {
        let mut cache = lock(&self.verified_keys);
        if removals.is_some_and(|seen| seen != cache.removals) {
            return;
        }
        if cache.keys.len() >= KEY_CACHE_ENTRIES {
            cache.keys.clear();
        }
        cache.keys.insert(*keys.account_id().as_bytes(), keys);
    }

    /// Forgets the keys of a removed account and counts the removal.
    pub(in crate::records) fn forget(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) {
        let mut cache = lock(&self.verified_keys);
        cache.keys.remove(account_id);
        cache.removals += 1;
    }
}

impl AccountKeyLookup for SqliteIdentityDocStore {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        let removals = {
            let cache = lock(&self.verified_keys);
            if let Some(keys) = cache.keys.get(account_id) {
                return Ok(Some(keys.clone()));
            }
            cache.removals
        };
        // The read connection: a lookup never waits for a writer.
        let stored = {
            let reader = self.database.reader();
            versioned::read(&reader, RecordTable::IdentityDoc, account_id, peek)?
        };
        let Some(stored) = stored else {
            return Ok(None);
        };
        let keys = Self::verify_stored(&stored, account_id, slot)?;
        self.remember(keys.clone(), Some(removals));
        Ok(Some(keys))
    }
}

/// Deletes every record of `account_id` inside `transaction`, which is a removal helper:
/// the delete guards let it delete, and no other transaction may. Whether the account had
/// a document. Its place is freed with the document (a trigger).
///
/// The records that depend on the document go first and in the same transaction: a
/// failure of any delete keeps all of them.
pub(in crate::records) fn delete_records(
    transaction: &Transaction<'_>,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<bool, RecordStoreError> {
    delete_guard::with_deletes(transaction, || {
        handle_entry::remove_account_records(transaction, account_id)?;
        bundle::delete_account(transaction, account_id)?;
        device_list::delete_row(transaction, account_id)?;
        versioned::delete(transaction, RecordTable::Profile, account_id)?;
        versioned::delete(transaction, RecordTable::IdentityDoc, account_id)
    })
}

impl IdentityDocStore for SqliteIdentityDocStore {
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        let publication = self.publication(record, header);
        write_path::publish(&self.database, &publication, &mut self.gate.slot())
    }

    fn publish_from_client(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        let publication = IdentityDocPublication {
            store: self,
            record,
            header,
            admission: Some(&self.admission),
        };
        write_path::publish(&self.database, &publication, &mut self.gate.slot())
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        versioned::fetch(
            &self.database.reader(),
            RecordTable::IdentityDoc,
            account_id,
        )
    }

    fn has_document(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<bool, RecordStoreError> {
        // `SELECT EXISTS`: the record column is never read, so a stored
        // document is neither copied nor decoded.
        admitted::has_document(&self.database.reader(), account_id)
    }

    fn remove_account(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, RecordStoreError> {
        let mut connection = self.database.writer();
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = delete_records(&transaction, account_id)?;
        let refresh = self
            .members
            .as_ref()
            .map(|members| members.refresh(account_id));
        write_path::commit(transaction, refresh)?;
        self.forget(account_id);
        Ok(removed)
    }
}
