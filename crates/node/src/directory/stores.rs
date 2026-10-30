// SPDX-License-Identifier: AGPL-3.0-only
//! Opening the record stores at node start-up (ADR 0014 sections 2.4, 2.7 and
//! 2.10; cards PS-370, PS-371, PS-353).
//!
//! The four stores share one database file, `directory.db` in the data
//! directory, and each opens it through the one helper of the records
//! (`RecordDatabase::open`: WAL, `synchronous = FULL`, every table and guard
//! trigger in one fixed order). They are wired as the records module documents:
//! the `IdentityDoc` store is the `AccountKeyLookup` of the others and the
//! `DeviceList` store purges bundles, and the intro queues when the node serves
//! them, through one [`CombinedPurge`].
//!
//! The policy for first documents is [`IdentityAdmissionArgs::policy`], never
//! `policy_or_closed`: a configuration that does not make a policy stops the
//! node here instead of opening it closed in silence.
//!
//! [`IdentityAdmissionArgs::policy`]: crate::config::IdentityAdmissionArgs::policy

use std::path::Path;
use std::sync::Arc;

use libp2p::PeerId;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::service::{ClientIdentityDocs, DirectoryService};
use crate::config::{Config, IdentityAdmissionError};
use crate::intro::{CombinedPurge, IntroPurgeAlreadyBound, IntroService};
use crate::records::RecordStoreError;
use crate::records::bundle::SqliteBundleStore;
use crate::records::device_list::SqliteDeviceListStore;
use crate::records::identity_doc::{
    IdentityAdmission, IdentityDocStore as _, SqliteIdentityDocStore,
};
use crate::records::prekeys::{PrekeyLimits, PrekeyLimitsError};
use crate::records::profile::SqliteProfileStore;

/// The file of the directory records in the data directory.
pub const DIRECTORY_DB_FILE: &str = "directory.db";

/// Why the node could not open its directory stores. Each variant makes the
/// node refuse to start.
#[derive(Debug, thiserror::Error)]
pub enum DirectoryOpenError {
    /// The flags of the admission of new identities do not make a policy.
    #[error("invalid admission of new identities: {0}")]
    Admission(#[from] IdentityAdmissionError),
    /// The one-time prekey limits are out of range.
    #[error("invalid one-time prekey limits: {0}")]
    Limits(#[from] PrekeyLimitsError),
    /// The database could not be opened or set up.
    #[error("cannot open the directory records: {0}")]
    Store(#[from] RecordStoreError),
}

/// The four record stores of a node, on one file.
pub struct DirectoryStores {
    identity_docs: Arc<SqliteIdentityDocStore>,
    device_lists: Arc<SqliteDeviceListStore>,
    profiles: Arc<SqliteProfileStore>,
    bundles: Arc<SqliteBundleStore>,
    /// The one purge hook of the `DeviceList` store; the intro half is bound
    /// when the node serves intro queues.
    purge: Arc<CombinedPurge>,
}

impl DirectoryStores {
    /// Opens the stores at `path` for the node `node_peer_id` (the peer id a
    /// batch of one-time prekeys must be signed for, ADR 0014 section 2.6 rule
    /// 3), with `admission` for the first documents that clients submit and the
    /// validated `limits`.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the file cannot be opened or set up.
    pub fn open(
        path: &Path,
        node_peer_id: &PeerId,
        admission: IdentityAdmission,
        limits: PrekeyLimits,
    ) -> Result<Self, RecordStoreError> {
        let identity_docs = Arc::new(SqliteIdentityDocStore::open_with_admission(
            path, admission,
        )?);
        let profiles = Arc::new(SqliteProfileStore::open(path, identity_docs.clone())?);
        let purge = Arc::new(CombinedPurge::new());
        let device_lists = Arc::new(SqliteDeviceListStore::open(
            path,
            identity_docs.clone(),
            purge.clone(),
        )?);
        let bundles = Arc::new(SqliteBundleStore::open(
            path,
            identity_docs.clone(),
            device_lists.clone(),
            node_peer_id,
            limits,
        )?);
        Ok(Self {
            identity_docs,
            device_lists,
            profiles,
            bundles,
            purge,
        })
    }

    /// Opens the stores of the node configured by `config`, in its data
    /// directory ([`DIRECTORY_DB_FILE`]).
    ///
    /// # Errors
    /// [`DirectoryOpenError`] when the admission flags make no policy, the
    /// prekey limits are out of range, or the database cannot be opened.
    pub fn open_for(config: &Config, node_peer_id: &PeerId) -> Result<Self, DirectoryOpenError> {
        let admission = config.identity_admission.policy()?;
        let limits = config.prekey_limits()?;
        let path = config.data_dir.join(DIRECTORY_DB_FILE);
        Ok(Self::open(&path, node_peer_id, admission, limits)?)
    }

    /// The bundle and prekey store: the intro custodian lookup reads it.
    #[must_use]
    pub fn bundles(&self) -> Arc<SqliteBundleStore> {
        self.bundles.clone()
    }

    /// Whether an `IdentityDoc` of `account_id` is stored: an existence-only
    /// query that copies no record (PS-632).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails.
    pub fn has_identity_doc(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, RecordStoreError> {
        self.identity_docs.has_document(account_id)
    }

    /// Adds the intro queues of `service` to the one purge hook of the
    /// `DeviceList` store: a key that stops being the active holder of its id
    /// loses its queue, inside the join's transaction and again after its
    /// commit (PS-515).
    ///
    /// # Errors
    /// [`IntroPurgeAlreadyBound`] when a service was bound before.
    pub fn bind_intro_purge(
        &self,
        service: Arc<IntroService>,
    ) -> Result<(), IntroPurgeAlreadyBound> {
        self.purge.bind_intro(service)
    }

    /// The service that answers directory requests over these stores. A client
    /// reaches the `IdentityDoc` store only through its admission policy.
    #[must_use]
    pub fn service(&self) -> DirectoryService {
        DirectoryService::new(
            ClientIdentityDocs::of(self.identity_docs.clone()),
            self.device_lists.clone(),
            self.profiles.clone(),
            self.bundles.clone(),
        )
    }
}

impl std::fmt::Debug for DirectoryStores {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DirectoryStores")
            .finish_non_exhaustive()
    }
}
