// SPDX-License-Identifier: AGPL-3.0-only
//! The directory rules, independent of the network: what to answer to a
//! [`DirectoryRequest`] (ADR 0014 section 2.2), by calling the record stores.
//!
//! **Every record that arrives here is a client submission.** An `IdentityDoc`
//! goes to `ClientIdentityDocs::submit`, which is `publish_from_client`: a
//! first document of an unknown account is subject to the node's admission
//! policy (`REGISTRATION_CLOSED`, `QUOTA_EXCEEDED`, the network of the
//! set). The service holds the `IdentityDoc` store only through that
//! narrow handle, which has no way to the ungated `publish`; no field of a
//! request chooses between the two (ADR 0014 section 2.4 and open point O6).
//! A replica or bridge channel, for authenticated members of a network, will
//! own the other handle.
//!
//! The service is synchronous and blocking (signature checks, `SQLite`); the
//! node runs it off the event loop of the swarm.

use std::sync::Arc;
use std::time::Instant;

use pigeon_crypto::device::DeviceId;
use pigeon_proto::directory::limits::fits_record_field;
use pigeon_proto::directory::{
    DeviceBundle, DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind,
};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::answer;
use super::publish_shares::{Admitted, AdmittedRequest, PublishShares, ShareHold};
use crate::connection_gate::SourceKeys;
use crate::networks::SetHealth;
use crate::records::bundle::{BundleFetchOutcome, BundleStore};
use crate::records::device_list::DeviceListStore;
use crate::records::handle_entry::{HandlePublish, HandleStore};
use crate::records::identity_doc::IdentityDocStore;
use crate::records::profile::ProfileStore;
use crate::records::{RecordPublishOutcome, RecordStoreError};

/// Who is asking and when: what the one-time prekey limits need (ADR 0014
/// section 2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requester {
    /// The keys of the source of the connection as the gate cut them: its base prefix and,
    /// for a native IPv6 source, its `/48` and `/32`. `None` for a connection with no IP
    /// source, which is never given a one-time prekey.
    pub source: Option<SourceKeys>,
    /// The time of the request.
    pub at: Instant,
}

/// The `IdentityDoc` store as a client may use it: submit a document, fetch
/// one. It cannot call the intake that skips the admission policy.
#[derive(Clone)]
pub struct ClientIdentityDocs(Arc<dyn IdentityDocStore>);

impl ClientIdentityDocs {
    /// The client-facing handle of `store`.
    #[must_use]
    pub fn of(store: Arc<dyn IdentityDocStore>) -> Self {
        Self(store)
    }

    /// A document that a client submitted (`publish_from_client`).
    fn submit(&self, record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        self.0.publish_from_client(record)
    }

    fn fetch(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        self.0.fetch(account_id)
    }

    fn has_document(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<bool, RecordStoreError> {
        self.0.has_document(account_id)
    }
}

/// The directory logic of one node: the four record stores and the share of
/// publishes each source prefix may have in flight.
#[derive(Clone)]
pub struct DirectoryService {
    identity_docs: ClientIdentityDocs,
    device_lists: Arc<dyn DeviceListStore>,
    profiles: Arc<dyn ProfileStore>,
    bundles: Arc<dyn BundleStore>,
    handles: Arc<dyn HandleStore>,
    shares: PublishShares,
    /// The network of the connections it answers: a username request does not
    /// name one.
    network: NetworkId,
    /// Told of a damage of the stores, for a set that closes on one.
    health: Option<SetHealth>,
}

impl DirectoryService {
    /// A service over the four stores of one node. `shares` is the one map of
    /// that node ([`DirectoryStores::publish_shares`](super::DirectoryStores::publish_shares)):
    /// there is no way to make a fresh one, so two services of a node count in
    /// the same share.
    #[must_use]
    pub fn new(
        identity_docs: ClientIdentityDocs,
        device_lists: Arc<dyn DeviceListStore>,
        profiles: Arc<dyn ProfileStore>,
        bundles: Arc<dyn BundleStore>,
        handles: Arc<dyn HandleStore>,
        shares: PublishShares,
    ) -> Self {
        Self {
            identity_docs,
            device_lists,
            profiles,
            bundles,
            handles,
            shares,
            network: NetworkId::public(),
            health: None,
        }
    }

    /// The same service for connections in `network`; without this it is the
    /// public one.
    #[must_use]
    pub fn in_network(self, network: NetworkId) -> Self {
        Self { network, ..self }
    }

    /// The same service, which tells `health` of a damage its stores meet.
    #[must_use]
    pub(crate) fn watched_by(self, health: SetHealth) -> Self {
        Self {
            health: Some(health),
            ..self
        }
    }

    /// Admits `request` of `requester` against the share of its source prefix, or
    /// `None` when it is a publish and the prefix has its whole share in flight:
    /// the caller drops it unanswered, with no job and no queue place (spec 4.5).
    /// The admitted request is what [`DirectoryService::handle`] takes; the share
    /// it holds ([`Admitted::share`]) is the caller's to keep until the request
    /// is over.
    #[must_use]
    pub fn admit(&self, requester: &Requester, request: DirectoryRequest) -> Option<Admitted> {
        self.shares.admit(requester, request)
    }

    /// The place that the proof of an account holds in the share of the source prefix of
    /// `requester`, or `None` as for [`DirectoryService::admit`].
    pub(crate) fn admit_proof(&self, requester: &Requester) -> Option<ShareHold> {
        self.shares.admit_proof(requester)
    }

    /// Whether an `IdentityDoc` of `account_id` is stored: an existence test
    /// that copies no record. It is not a wire request; the node's own
    /// code asks it, for example the stored-account check of a linking publish.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the store fails; the caller fails closed.
    pub fn has_identity_doc(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, RecordStoreError> {
        self.identity_docs.has_document(account_id)
    }

    /// Answers the admitted `request` of `requester`, keeping the place the
    /// request holds in its share until it returns. A request the stores cannot
    /// answer because they fail is `INTERNAL`; nothing here panics on input. `None` is
    /// a request dropped unanswered because every verification place is taken
    /// and the wait queue is full: nothing was decided or stored, and the node
    /// ends the stream with no bytes, as for a request over the rate (spec 4.5).
    #[must_use]
    pub fn handle(
        &self,
        requester: &Requester,
        request: AdmittedRequest,
    ) -> Option<DirectoryResponse> {
        // The hold of the place lives to the end of this function, so the place
        // is not free while a store works, whatever the caller did with its share.
        let (request, _place) = request.into_parts();
        let answered = match request {
            DirectoryRequest::PublishRecord { kind, record } => self.publish_record(kind, &record),
            DirectoryRequest::FetchRecord { kind, account_id } => {
                self.fetch_record(kind, &account_id)
            }
            DirectoryRequest::PublishBundle(bundle) => self.publish_bundle(&bundle),
            DirectoryRequest::PublishPrekeys(batch) => batch.encode().map_or_else(
                |_| Ok(DirectoryResponse::error(ErrorCode::Invalid)),
                |bytes| {
                    self.bundles
                        .publish_prekeys(&bytes)
                        .map(answer::prekey_outcome)
                },
            ),
            DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            } => self.fetch_bundle(requester, &account_id, device_id),
            DirectoryRequest::PublishHandle {
                index_kind,
                index_key,
                record,
            } => self
                .handles
                .publish(&HandlePublish {
                    index_kind: index_kind.into(),
                    network_id: &self.network,
                    index_key,
                    record: &record,
                })
                .map(answer::handle_outcome),
            DirectoryRequest::LookupHandle { index_key } => self
                .handles
                .lookup(&self.network, &index_key)
                .map(answer::handle_page),
            DirectoryRequest::SearchHandles {
                name_key,
                after_account_id,
            } => self
                .handles
                .search(&self.network, &name_key, after_account_id.as_ref())
                .map(answer::handle_page),
            // They are about the connection: the node answers them before any set is
            // chosen.
            DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => Ok(DirectoryResponse::error(ErrorCode::Invalid)),
        };
        if let (Err(error), Some(health)) = (&answered, &self.health) {
            health.note(error);
        }
        answer::store_result(answered)
    }

    fn publish_record(
        &self,
        kind: RecordKind,
        record: &[u8],
    ) -> Result<DirectoryResponse, RecordStoreError> {
        match kind {
            RecordKind::IdentityDoc => self
                .identity_docs
                .submit(record)
                .map(answer::record_outcome),
            RecordKind::DeviceList => self
                .device_lists
                .publish(record)
                .map(answer::device_list_outcome),
            RecordKind::Profile => self.profiles.publish(record).map(answer::record_outcome),
        }
    }

    fn fetch_record(
        &self,
        kind: RecordKind,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<DirectoryResponse, RecordStoreError> {
        let stored = match kind {
            RecordKind::IdentityDoc => self.identity_docs.fetch(account_id)?,
            RecordKind::DeviceList => self.device_lists.fetch(account_id)?,
            RecordKind::Profile => self.profiles.fetch(account_id)?,
        };
        Ok(match stored {
            // A stored record is at most the record cap by the stores' own
            // rule; a longer one cannot be sent and is a fault of the store.
            Some(record) if !fits_record_field(record.len()) => {
                DirectoryResponse::error(ErrorCode::Internal)
            }
            Some(record) => DirectoryResponse::FetchRecord { record },
            None => DirectoryResponse::error(ErrorCode::NotFound),
        })
    }

    fn publish_bundle(&self, bundle: &DeviceBundle) -> Result<DirectoryResponse, RecordStoreError> {
        let Ok(bytes) = bundle.encode() else {
            return Ok(DirectoryResponse::error(ErrorCode::Invalid));
        };
        self.bundles
            .publish_bundle(&bytes)
            .map(answer::bundle_outcome)
    }

    fn fetch_bundle(
        &self,
        requester: &Requester,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<DirectoryResponse, RecordStoreError> {
        let Ok(device_id) = DeviceId::new(device_id) else {
            return Ok(DirectoryResponse::error(ErrorCode::Invalid));
        };
        let outcome =
            self.bundles
                .fetch_bundle(account_id, device_id, requester.source, requester.at)?;
        Ok(match outcome {
            BundleFetchOutcome::NotFound => DirectoryResponse::error(ErrorCode::NotFound),
            BundleFetchOutcome::Served {
                bundle,
                one_time_prekey,
            } => match DeviceBundle::decode(&bundle) {
                Ok(bundle) => DirectoryResponse::FetchBundle {
                    bundle: Box::new(bundle),
                    one_time_prekey,
                },
                // The store keeps canonical bytes it verified when it took
                // them: a row that no longer decodes is a fault, not a refusal.
                Err(_) => answer::store_failure(&RecordStoreError::CorruptRecord),
            },
        })
    }
}
