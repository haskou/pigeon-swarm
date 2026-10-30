// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the `IdentityDoc` store: one row per account, a write
//! decided outside the locks and stored in one `BEGIN IMMEDIATE` transaction
//! (see [`write_path`](crate::records::write_path)).
//!
//! Why `IMMEDIATE`: the row is read again and rewritten. The write lock is taken
//! before that read, so the row the decision used (floor and pinned key) is the
//! one that gets replaced, or the decision is made again (ADR 0014 section 2.5
//! step 6).

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Mutex;

use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, IdentityDoc, Signed};
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::admission::is_full;
use super::{AdmissionRefusal, IdentityAdmission, IdentityDocStore, account_of, admitted, peek};
use crate::records::RecordStoreError;
use crate::records::bundle;
use crate::records::database::RecordDatabase;
use crate::records::delete_guard;
use crate::records::device_list::{self, AccountKeyLookup, RecordFormat};
use crate::records::versioned::{
    self, FloorVerdict, Header, RecordPublishOutcome, RecordTable, StoredRecord, check_floor,
};
use crate::records::write_path::{self, Decided, Publication};
use crate::store::lock;

/// How many accounts' verified keys are kept in memory. A performance bound,
/// not a rule: when it is reached the cache is emptied and a lookup verifies
/// the stored document again. A key is 2 KiB, so this is about 8 MiB.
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
/// per database file per process, and no other process may write the file.**
/// An account removed through another handle (or another process) does not clear
/// this handle's cache: a re-created account with a new ML-DSA key would then be
/// checked against the old pinned key, and the other record stores would verify
/// against keys of a removed account. Share one `Arc` of the store with the
/// `DeviceList` and `Profile` stores. (Tests open a second handle only to model a
/// restart, never alongside a live one that removes accounts.)
///
/// A lookup is answered without the write lock, so it can still return the
/// keys of an account that is being removed; the stores that use them re-check
/// the account inside their write transaction (`check_keys`).
pub struct SqliteIdentityDocStore {
    database: RecordDatabase,
    /// Who may bring a first document in through a client (PS-371).
    admission: IdentityAdmission,
    /// Taken for an instant, never while the database is read or written.
    verified_keys: Mutex<KeyCache>,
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
        Self::open_with_admission(path, IdentityAdmission::Closed)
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
        admission: IdentityAdmission,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            database: RecordDatabase::open(path)?,
            admission,
            verified_keys: Mutex::new(KeyCache::default()),
        })
    }

    /// The database of this store, for tests that run a statement on the
    /// connection the store uses (the delete guards of PS-767). Never part of
    /// the product API.
    #[cfg(test)]
    pub(in crate::records) fn database_for_tests(&self) -> &RecordDatabase {
        &self.database
    }

    /// The keys of a stored document, verified. A document that does not
    /// verify, or that is not the account's, is an error, never "no keys".
    fn verify_stored(
        stored: &StoredRecord,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<AccountKeys, RecordStoreError> {
        let account = account_of(&stored.record).map_err(|_| RecordStoreError::CorruptRecord)?;
        if account.as_bytes() != account_id {
            return Err(RecordStoreError::CorruptRecord);
        }
        VerifiedIdentityDoc::verify(&stored.record, &account, None, None)
            .map(|verified| verified.keys().clone())
            .map_err(|_| RecordStoreError::CorruptRecord)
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
    fn forget(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) {
        let mut cache = lock(&self.verified_keys);
        cache.keys.remove(account_id);
        cache.removals += 1;
    }
}

impl AccountKeyLookup for SqliteIdentityDocStore {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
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
        let keys = Self::verify_stored(&stored, account_id)?;
        self.remember(keys.clone(), Some(removals));
        Ok(Some(keys))
    }
}

impl IdentityDocStore for SqliteIdentityDocStore {
    fn publish(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        let header = match peek(record) {
            Ok(header) => header,
            Err(error) => return Ok(RecordPublishOutcome::Invalid(error)),
        };
        let publication = IdentityDocPublication {
            store: self,
            record,
            header,
            admission: None,
        };
        write_path::publish(&self.database, &publication)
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
        write_path::publish(&self.database, &publication)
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
        // This transaction is the removal helper: the delete guards let it
        // delete, and no other transaction may.
        let removed = delete_guard::with_deletes(&transaction, || {
            // The records that depend on the document go first and in the same
            // transaction: a failure of any delete keeps all of them. The place
            // of the account is freed by the delete of its document (a trigger).
            bundle::delete_account(&transaction, account_id)?;
            device_list::delete_row(&transaction, account_id)?;
            versioned::delete(&transaction, RecordTable::Profile, account_id)?;
            versioned::delete(&transaction, RecordTable::IdentityDoc, account_id)
        })?;
        transaction.commit()?;
        self.forget(account_id);
        Ok(removed)
    }
}

/// A decision to store: the keys that were verified, the version and the format.
#[derive(Debug)]
struct Pending {
    keys: AccountKeys,
    version: u64,
    format: RecordFormat,
}

/// One received document.
struct IdentityDocPublication<'received> {
    store: &'received SqliteIdentityDocStore,
    record: &'received [u8],
    header: Header,
    /// The policy for a first document, when a client submitted it; `None` for a
    /// record that was admitted elsewhere (replication, a bridge).
    admission: Option<&'received IdentityAdmission>,
}

/// `QUOTA_EXCEEDED` when `admitted` identities already fill `max_identities`.
fn over_quota(admitted: u64, max_identities: NonZeroU64) -> Option<RecordPublishOutcome> {
    is_full(admitted, max_identities).then_some(RecordPublishOutcome::Refused(
        AdmissionRefusal::QuotaExceeded,
    ))
}

impl IdentityDocPublication<'_> {
    /// The cheap refusals of a first document that a client submitted, before
    /// any signature is checked: the switch, the networks it lists, and the
    /// quota as the count stands now. Final for the switch and the networks;
    /// the quota is decided again under the write lock ([`Publication::guard`]).
    fn refusal_of_a_first_document(
        &self,
    ) -> Result<Option<RecordPublishOutcome>, RecordStoreError> {
        let Some(admission) = self.admission else {
            return Ok(None);
        };
        let listed = match Signed::<IdentityDoc>::decode(self.record) {
            Ok(signed) => signed.fields.network_ids,
            Err(error) => return Ok(Some(RecordPublishOutcome::Invalid(error.into()))),
        };
        let max_identities = match admission.judge_document(&listed) {
            Ok(max_identities) => max_identities,
            Err(refusal) => return Ok(Some(RecordPublishOutcome::Refused(refusal))),
        };
        let admitted = admitted::count(&self.store.database.reader())?;
        Ok(over_quota(admitted, max_identities))
    }
}

impl Publication for IdentityDocPublication<'_> {
    type Row = Option<StoredRecord>;
    type Change = Pending;
    type Answer = RecordPublishOutcome;

    fn read(&self, connection: &Connection) -> Result<Self::Row, RecordStoreError> {
        versioned::read(
            connection,
            RecordTable::IdentityDoc,
            &self.header.account_id,
            peek,
        )
    }

    fn decide(
        &self,
        row: &Self::Row,
    ) -> Result<Decided<Pending, RecordPublishOutcome>, RecordStoreError> {
        let format = match check_floor(row.as_ref(), self.record, self.header) {
            FloorVerdict::Settled(outcome) => return Ok(Decided::Answer(outcome)),
            FloorVerdict::Above(format) => format,
        };
        if row.is_none()
            && let Some(refusal) = self.refusal_of_a_first_document()?
        {
            return Ok(Decided::Answer(refusal));
        }
        // The pinned key is that of the stored document, verified here from the
        // row the decision is made on (not from the cache, which a removal can
        // empty at any time).
        let pinned = match row {
            Some(stored) => Some(SqliteIdentityDocStore::verify_stored(
                stored,
                &self.header.account_id,
            )?),
            None => None,
        };
        let account = match account_of(self.record) {
            Ok(account) => account,
            Err(error) => return Ok(Decided::Answer(RecordPublishOutcome::Invalid(error))),
        };
        let verified = match VerifiedIdentityDoc::verify(
            self.record,
            &account,
            pinned.as_ref().map(AccountKeys::identity_pq_public_key),
            None,
        ) {
            Ok(verified) => verified,
            Err(error) => return Ok(Decided::Answer(RecordPublishOutcome::Invalid(error))),
        };
        Ok(Decided::Write(Pending {
            keys: verified.keys().clone(),
            version: verified.version(),
            format,
        }))
    }

    fn guard(
        &self,
        connection: &Connection,
    ) -> Result<Option<RecordPublishOutcome>, RecordStoreError> {
        // The decision used the row, and the write path compares that row with
        // the one under the lock: there are no keys from elsewhere to re-check.
        // What it cannot know is the count, which other first documents move:
        // for a first document from a client the place is counted here, under
        // the write lock, so two of them cannot both take the last one (PS-371).
        let Some(admission) = self.admission else {
            return Ok(None);
        };
        if admitted::has_document(connection, &self.header.account_id)? {
            return Ok(None);
        }
        // A closed node refused every first document in `decide`, which runs
        // again when the row changed under the lock, so only a quota is left.
        let Some(max_identities) = admission.max_identities() else {
            return Ok(None);
        };
        Ok(over_quota(admitted::count(connection)?, max_identities))
    }

    fn store(
        &self,
        transaction: &Transaction<'_>,
        row: &Self::Row,
        pending: &Pending,
    ) -> Result<RecordPublishOutcome, RecordStoreError> {
        versioned::write(
            transaction,
            RecordTable::IdentityDoc,
            &self.header.account_id,
            self.record,
            pending.format,
        )?;
        // `row` is the row under the lock: none means this document is the first
        // of the account, and a client's first document takes a place.
        if row.is_none() && self.admission.is_some() {
            admitted::record(transaction, &self.header.account_id)?;
        }
        Ok(RecordPublishOutcome::Accepted {
            version: pending.version,
        })
    }

    fn committed(&self, pending: &Pending) {
        self.store.remember(pending.keys.clone(), None);
    }
}
