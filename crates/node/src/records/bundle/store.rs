// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` adapter of the bundle and prekey store: one file shared with the
//! record stores, every write one `BEGIN IMMEDIATE` transaction that re-reads
//! the floor it compares against (ADR 0014 section 2.5 step 6).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use libp2p::PeerId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;
use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::identity_records::device_join::stand_in::StandInDeviceJoin;
use pigeon_crypto::prekey_batch::VerifiedPrekeyBatch;
use pigeon_proto::directory::{DeviceBundle, DirectoryEncodingError, PrekeyBatch};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::TransactionBehavior;

use super::schema::StoredBundle;
use super::{BundleFetchOutcome, BundlePublishOutcome, BundleStore, authority, fetch, schema};
use crate::connection_gate::SourcePrefix;
use crate::records::RecordStoreError;
use crate::records::database::RecordDatabase;
use crate::records::device_floors;
use crate::records::device_list::{AccountKeyLookup, DeviceListStore, StandInListRecord};
use crate::records::prekeys::{
    PrekeyLimits, PrekeyPublishOutcome, PrekeyRateLimiter, TargetDevice, batch,
};
use crate::records::refusal::Refusal;

/// The node's bundle and prekey store on a `SQLite` file.
pub struct SqliteBundleStore {
    pub(super) device_lists: Arc<dyn DeviceListStore>,
    keys: Arc<dyn AccountKeyLookup>,
    node_peer_id: Vec<u8>,
    pub(super) limits: PrekeyLimits,
    /// Its writer is always taken before `rate` when both are needed.
    pub(super) database: RecordDatabase,
    pub(super) rate: Mutex<PrekeyRateLimiter>,
    /// What a custodian lookup decodes for an account it has no join for, so a
    /// miss costs what a hit costs (`custodian.rs`, ADR 0021 section 2.14).
    pub(super) stand_in_join: StandInDeviceJoin,
    /// The copy and decode of a stored list that the same lookup repeats for a
    /// miss (`custodian.rs`).
    pub(super) stand_in_record: StandInListRecord,
}

impl std::fmt::Debug for SqliteBundleStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteBundleStore")
            .finish_non_exhaustive()
    }
}

impl SqliteBundleStore {
    /// Opens (and creates, if needed) the store in the database at `path`, the
    /// file of the record stores (WAL, `synchronous = FULL`).
    ///
    /// `device_lists` authorizes the writers, `keys` supplies the keys of the
    /// stored `IdentityDoc`s, `node_peer_id` is the node's own peer id that a
    /// batch must be signed for (ADR 0014 section 2.6 rule 3) and `limits` are
    /// the validated limits of the node configuration. The `DeviceList` store
    /// of the same file is opened with a [`BundlePurge`](super::BundlePurge), which has no
    /// state, so the two stores do not need each other to open.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up;
    /// [`RecordStoreError::Collaborator`] when the stand-in join of the
    /// custodian lookup cannot be made (no randomness).
    pub fn open(
        path: &Path,
        keys: Arc<dyn AccountKeyLookup>,
        device_lists: Arc<dyn DeviceListStore>,
        node_peer_id: &PeerId,
        limits: PrekeyLimits,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            device_lists,
            keys,
            node_peer_id: node_peer_id.to_bytes(),
            limits,
            database: RecordDatabase::open(path)?,
            rate: Mutex::new(PrekeyRateLimiter::new(limits)),
            stand_in_join: StandInDeviceJoin::typical()
                .map_err(|error| RecordStoreError::Collaborator(Box::new(error)))?,
            stand_in_record: StandInListRecord::new(StandInDeviceJoin::TYPICAL_DEVICE_COUNT)
                .map_err(|error| RecordStoreError::Collaborator(Box::new(error)))?,
        })
    }
}

impl BundleStore for SqliteBundleStore {
    fn publish_bundle(&self, record: &[u8]) -> Result<BundlePublishOutcome, RecordStoreError> {
        let bundle = match DeviceBundle::decode(record) {
            Ok(bundle) => bundle,
            Err(error) => return Ok(refused(DirectoryError::Encoding(error))),
        };
        let account_id = bundle.account_id;
        // Before the lock: see `AccountKeyLookup`.
        let Some(keys) = self.keys.account_keys(&account_id)? else {
            return Ok(BundlePublishOutcome::Refused(Refusal::UnknownAccount));
        };
        let device_id = match device_id_of(bundle.device_id) {
            Ok(device_id) => device_id,
            Err(refusal) => return Ok(BundlePublishOutcome::Refused(refusal)),
        };
        let Some(device) = self.device_lists.active_device(&account_id, device_id)? else {
            return Ok(BundlePublishOutcome::Refused(Refusal::DeviceNotActive));
        };
        super::super::probe::reached();
        let verified = match VerifiedDeviceBundle::verify(&bundle, &keys, &device) {
            Ok(verified) => verified,
            Err(error) => return Ok(refused(error)),
        };
        let writer_key = device.key().serialize();
        let mut connection = self.database.writer();
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(refusal) = authority::confirm(&transaction, &keys, &device)? {
            return Ok(BundlePublishOutcome::Refused(refusal));
        }
        // The floor is the key's and is read in this transaction: it is still
        // there after a purge, and no concurrent writer can lower it.
        let floor = device_floors::read(&transaction, &account_id, &writer_key)?.bundle_version;
        let stored =
            schema::read_written_by(&transaction, &account_id, device_id.get(), &writer_key)?;
        if let Some(settled) = settle_against_floor(floor, stored, record, verified.version())? {
            return Ok(settled);
        }
        let written = schema::write(
            &transaction,
            &account_id,
            device_id.get(),
            &writer_key,
            record,
        )
        .and_then(|()| {
            device_floors::raise_bundle_version(
                &transaction,
                &account_id,
                &writer_key,
                verified.version(),
            )
        });
        match written {
            Ok(()) => {}
            Err(error) if error.is_missing_identity_doc() => {
                return Ok(BundlePublishOutcome::Refused(Refusal::UnknownAccount));
            }
            Err(error) => return Err(error),
        }
        transaction.commit()?;
        Ok(BundlePublishOutcome::Accepted {
            version: verified.version(),
        })
    }

    fn publish_prekeys(&self, request: &[u8]) -> Result<PrekeyPublishOutcome, RecordStoreError> {
        let received = match PrekeyBatch::decode(request) {
            Ok(received) => received,
            Err(error) => return Ok(prekeys_refused(DirectoryError::Encoding(error))),
        };
        let account_id = received.account_id;
        let Some(keys) = self.keys.account_keys(&account_id)? else {
            return Ok(PrekeyPublishOutcome::Refused(Refusal::UnknownAccount));
        };
        let device_id = match device_id_of(received.device_id) {
            Ok(device_id) => device_id,
            Err(refusal) => return Ok(PrekeyPublishOutcome::Refused(refusal)),
        };
        let Some(device) = self.device_lists.active_device(&account_id, device_id)? else {
            return Ok(PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive));
        };
        super::super::probe::reached();
        let signed =
            match VerifiedPrekeyBatch::verify_signature(&received, &self.node_peer_id, &device) {
                Ok(signed) => signed,
                Err(error) => return Ok(prekeys_refused(error)),
            };
        let target = TargetDevice {
            account_id,
            device_id,
        };
        let mut connection = self.database.writer();
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(refusal) = authority::confirm(&transaction, &keys, &device)? {
            return Ok(PrekeyPublishOutcome::Refused(refusal));
        }
        let stored = batch::store(
            &transaction,
            &target,
            device.key(),
            signed,
            self.limits.pool_size().get(),
        );
        let outcome = match stored {
            Ok(outcome) => outcome,
            Err(error) if error.is_missing_identity_doc() => {
                return Ok(PrekeyPublishOutcome::Refused(Refusal::UnknownAccount));
            }
            Err(error) => return Err(error),
        };
        // Only a stored batch wrote anything; every other answer rolls back.
        if matches!(outcome, PrekeyPublishOutcome::Stored { .. }) {
            transaction.commit()?;
        }
        Ok(outcome)
    }

    fn fetch_bundle(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
        requester: Option<SourcePrefix>,
        now: Instant,
    ) -> Result<BundleFetchOutcome, RecordStoreError> {
        fetch::fetch(self, account_id, device_id, requester, now)
    }
}

/// The answer for a bundle at or below the key's floor, or `None` for one above
/// it. A bundle byte-identical to the stored one is answered as applied; after a
/// purge there are no stored bytes, so an equal version is `STALE` (ADR 0014
/// section 2.6, "The purge deletes the bytes and the keys, never the floors").
///
/// A stored bundle whose version is not the floor's cannot happen (the same
/// transaction writes both) and is [`RecordStoreError::CorruptRecord`].
fn settle_against_floor(
    floor: Option<u64>,
    stored: Option<StoredBundle>,
    record: &[u8],
    version: u64,
) -> Result<Option<BundlePublishOutcome>, RecordStoreError> {
    if let Some(stored) = stored {
        if floor != Some(stored.version) {
            return Err(RecordStoreError::CorruptRecord);
        }
        if stored.record == record {
            return Ok(Some(BundlePublishOutcome::Identical {
                version: stored.version,
            }));
        }
    }
    Ok(floor
        .filter(|floor| version <= *floor)
        .map(|current| BundlePublishOutcome::Stale { current }))
}

fn refused(error: DirectoryError) -> BundlePublishOutcome {
    BundlePublishOutcome::Refused(Refusal::of(error))
}

fn prekeys_refused(error: DirectoryError) -> PrekeyPublishOutcome {
    PrekeyPublishOutcome::Refused(Refusal::of(error))
}

/// The device id of a decoded message. The decoders already refused one outside
/// 1 to 127 as a `uint32`; this is the typed value, and the refusal cannot
/// happen for a decoded message.
fn device_id_of(device_id: u8) -> Result<DeviceId, Refusal> {
    DeviceId::new(device_id).map_err(|_| {
        Refusal::Invalid(DirectoryError::Encoding(
            DirectoryEncodingError::InvalidDeviceId(u32::from(device_id)),
        ))
    })
}
