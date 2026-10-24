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
use pigeon_crypto::prekey_batch::VerifiedPrekeyBatch;
use pigeon_proto::directory::{DeviceBundle, DirectoryEncodingError, PrekeyBatch};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::TransactionBehavior;

use super::{BundleFetchOutcome, BundlePublishOutcome, BundleStore, authority, fetch, schema};
use crate::connection_gate::SourcePrefix;
use crate::records::RecordStoreError;
use crate::records::database::RecordDatabase;
use crate::records::device_list::{AccountKeyLookup, DeviceListStore};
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
    /// [`RecordStoreError::Database`] when the file cannot be opened or set up.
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
        let stored =
            schema::read_written_by(&transaction, &account_id, device_id.get(), &writer_key)?;
        if let Some(stored) = stored {
            if stored.record == record {
                return Ok(BundlePublishOutcome::Identical {
                    version: stored.version,
                });
            }
            if verified.version() <= stored.version {
                return Ok(BundlePublishOutcome::Stale {
                    current: stored.version,
                });
            }
        }
        let written = schema::write(
            &transaction,
            &account_id,
            device_id.get(),
            &writer_key,
            record,
        );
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
