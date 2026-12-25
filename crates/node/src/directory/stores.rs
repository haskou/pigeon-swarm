// SPDX-License-Identifier: AGPL-3.0-only
//! Opening the record stores at node start-up (ADR 0014 sections 2.4, 2.7 and 2.10).
//! The five stores share one database file, `directory.db` in the data directory, and
//! each opens it through the one helper of the records (`RecordDatabase::open`). They
//! are wired as the records module documents: the `IdentityDoc` store is the
//! `AccountKeyLookup` of the others and the `DeviceList` store purges bundles, and the
//! intro queues when the node serves them, through one [`CombinedPurge`].
//!
//! The policy for first documents is [`IdentityAdmissionArgs::policy`], never
//! `policy_or_closed`: a configuration that does not make a policy stops the node here
//! instead of opening it closed in silence.
//!
//! [`IdentityAdmissionArgs::policy`]: crate::config::IdentityAdmissionArgs::policy

use std::path::Path;
use std::sync::Arc;

use libp2p::PeerId;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::publish_shares::{PublishLimits, PublishShareError, PublishShares};
use super::service::{ClientIdentityDocs, DirectoryService};
use crate::config::{Config, IdentityAdmissionError, SetLimits};
use crate::intro::{CombinedPurge, IntroPurgeAlreadyBound, IntroService};
use crate::records::RecordStoreError;
use crate::records::bundle::SqliteBundleStore;
use crate::records::device_list::SqliteDeviceListStore;
use crate::records::handle_entry::{HandleConfigError, HandleStoreSetup, SqliteHandleStore};
use crate::records::identity_doc::{
    IdentityDocStore as _, NetworkAdmission, SqliteIdentityDocStore,
};
use crate::records::prekeys::{PrekeyLimits, PrekeyLimitsError};
use crate::records::profile::SqliteProfileStore;
use crate::records::verification_gate::VerificationLimitsError;

mod gate;

use gate::node_gate;
pub use gate::{DirectoryCharter, DirectoryGate, NodeGate};

/// The file of the directory records in the data directory.
pub const DIRECTORY_DB_FILE: &str = "directory.db";

/// Why the node could not open its directory stores. Each variant makes the
/// node refuse to start.
#[derive(Debug, thiserror::Error)]
pub enum DirectoryOpenError {
    /// The flags of the admission of new identities do not make a policy.
    #[error("invalid admission of new identities")]
    Admission(#[from] IdentityAdmissionError),
    /// The one-time prekey limits are out of range.
    #[error("invalid one-time prekey limits")]
    Limits(#[from] PrekeyLimitsError),
    /// The limit on concurrent record verifications, its queue or the job bound
    /// is out of range.
    #[error("invalid record verification limits")]
    Verification(#[from] VerificationLimitsError),
    /// The share of publishes per source prefix is out of range.
    #[error("invalid share of publishes per source prefix")]
    PublishShare(#[from] PublishShareError),
    /// The handle limits, the clock skew or the reserved names are refused.
    #[error("invalid handle limits")]
    Handles(#[from] HandleConfigError),
    /// The database could not be opened or set up.
    #[error("cannot open the directory records")]
    Store(#[from] RecordStoreError),
}

/// The five record stores of a node, on one file.
pub struct DirectoryStores {
    identity_docs: Arc<SqliteIdentityDocStore>,
    handles: Arc<SqliteHandleStore>,
    device_lists: Arc<SqliteDeviceListStore>,
    profiles: Arc<SqliteProfileStore>,
    bundles: Arc<SqliteBundleStore>,
    /// The one purge hook of the `DeviceList` store; the intro half is bound
    /// when the node serves intro queues.
    purge: Arc<CombinedPurge>,
    /// The network whose records these are.
    network: NetworkId,
    /// The one verification gate of the node.
    gate: NodeGate,
    /// The one map of publishes in flight per source prefix, shared by every
    /// service of this node.
    shares: PublishShares,
}

impl DirectoryStores {
    /// Opens the stores at `path` for the node `node_peer_id` (the peer id a batch
    /// of one-time prekeys must be signed for, ADR 0014 section 2.6 rule 3), with
    /// `admission` for the first documents that clients submit, the validated
    /// `limits`, the `handles` setup (limits, reserved names, clock skew and the
    /// clock) and the node's one verification `gate`: every store takes the same
    /// `Arc`, so a publish through any of them draws on one limit (built once in
    /// [`DirectoryStores::open_for`]). `publishes` is the validated share of publishes one
    /// source prefix may have in flight and the verification limit it is clamped to
    /// ([`PublishLimits`]): the one map that counts them, at every level of a source,
    /// is built here, so every service of this node shares it.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the file cannot be opened or set up.
    pub fn open(
        path: &Path,
        node_peer_id: &PeerId,
        admission: NetworkAdmission,
        limits: PrekeyLimits,
        handles: HandleStoreSetup,
        gate: &NodeGate,
        publishes: PublishLimits,
    ) -> Result<Self, RecordStoreError> {
        let shares = PublishShares::new(publishes);
        Self::open_sharing(path, node_peer_id, admission, limits, handles, gate, shares)
    }

    /// Opens the stores of another network of the same node at `path`: with the
    /// limits and the admission of `set`, and with the verification gate and the
    /// publish shares of these stores, which a node has once.
    ///
    /// # Errors
    /// [`DirectoryOpenError`] when the prekey limits are out of range or the
    /// database cannot be opened.
    pub fn open_beside(
        &self,
        path: &Path,
        config: &Config,
        node_peer_id: &PeerId,
        set: &SetLimits,
    ) -> Result<Self, DirectoryOpenError> {
        Ok(Self::open_sharing(
            path,
            node_peer_id,
            set.identities.clone(),
            config.prekey_limits()?,
            HandleStoreSetup {
                config: set.handles.clone(),
                clock: Arc::new(SystemClock),
            },
            &self.gate,
            self.shares.clone(),
        )?)
    }

    fn open_sharing(
        path: &Path,
        node_peer_id: &PeerId,
        admission: NetworkAdmission,
        limits: PrekeyLimits,
        handles: HandleStoreSetup,
        gate: &NodeGate,
        shares: PublishShares,
    ) -> Result<Self, RecordStoreError> {
        let network = admission.network().clone();
        let handle_admission = admission.clone();
        let identity_docs = Arc::new(SqliteIdentityDocStore::open_with_admission(
            path,
            admission,
            gate.clone(),
        )?);
        let handles = Arc::new(SqliteHandleStore::open(
            path,
            handle_admission,
            handles,
            gate.clone(),
        )?);
        let profiles = Arc::new(SqliteProfileStore::open(
            path,
            identity_docs.clone(),
            gate.clone(),
        )?);
        let purge = Arc::new(CombinedPurge::new());
        let device_lists = Arc::new(SqliteDeviceListStore::open(
            path,
            identity_docs.clone(),
            purge.clone(),
            gate.clone(),
        )?);
        let bundles = Arc::new(SqliteBundleStore::open(
            path,
            identity_docs.clone(),
            device_lists.clone(),
            node_peer_id,
            limits,
            gate.clone(),
        )?);
        Ok(Self {
            identity_docs,
            handles,
            device_lists,
            profiles,
            bundles,
            purge,
            network,
            gate: gate.clone(),
            shares,
        })
    }

    /// Opens the stores of the node configured by `config`, in its data
    /// directory ([`DIRECTORY_DB_FILE`]).
    ///
    /// # Errors
    /// [`DirectoryOpenError`] when the admission flags make no policy, the
    /// prekey limits, the verification limits or the share of publishes per source
    /// prefix are out of range, or the database cannot be opened.
    pub fn open_for(config: &Config, node_peer_id: &PeerId) -> Result<Self, DirectoryOpenError> {
        let admission = NetworkAdmission::public(config.identity_admission.policy()?);
        let limits = config.prekey_limits()?;
        let verification = config.verification_limits()?;
        let publishes = PublishLimits::of_config(config)?;
        let handles = HandleStoreSetup {
            config: config
                .handles
                .config(config.store_limits().max_total_bytes)?,
            clock: Arc::new(SystemClock),
        };
        let gate = node_gate(&verification);
        let path = config.data_dir.join(DIRECTORY_DB_FILE);
        Ok(Self::open(
            &path,
            node_peer_id,
            admission,
            limits,
            handles,
            &gate,
            publishes,
        )?)
    }

    /// The bundle and prekey store: the intro custodian lookup reads it.
    #[must_use]
    pub fn bundles(&self) -> Arc<SqliteBundleStore> {
        self.bundles.clone()
    }

    /// Whether an `IdentityDoc` of `account_id` is stored: an existence-only
    /// query that copies no record.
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
    /// commit.
    ///
    /// # Errors
    /// [`IntroPurgeAlreadyBound`] when a service was bound before.
    pub fn bind_intro_purge(
        &self,
        service: Arc<IntroService>,
    ) -> Result<(), IntroPurgeAlreadyBound> {
        self.purge.bind_intro(service)
    }

    /// The one map of publishes in flight per source prefix of this node, for a
    /// service built over other handles of the same stores
    /// ([`DirectoryService::new`]). It is the node's own `Arc`: a service built
    /// with it counts in the same share as [`DirectoryStores::service`].
    #[must_use]
    pub fn publish_shares(&self) -> PublishShares {
        self.shares.clone()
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
            self.handles.clone(),
            self.shares.clone(),
        )
        .in_network(self.network.clone())
    }
}

impl std::fmt::Debug for DirectoryStores {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DirectoryStores")
            .finish_non_exhaustive()
    }
}
