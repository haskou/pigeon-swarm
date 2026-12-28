// SPDX-License-Identifier: AGPL-3.0-only
//! The bundle and prekey requests of the directory, for the tests that play a
//! device or a contact at a real node.
//!
//! The SDK API has no call that publishes or fetches a bundle (the profile does
//! it inside its own publication and send paths), and no client can send a
//! request except through `DirectoryClient`. This connection is a double of the
//! node, as the port allows: it carries each request of a bundle call inside a
//! record call of the client (`publish_record` or `fetch_record`), replaces the
//! carried request by the bundle request on its way to the real node, and keeps
//! the real answer for the caller. Every other request passes unchanged.

use std::sync::{Arc, Mutex};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_proto::directory::{
    DeviceBundle, DirectoryRequest, DirectoryResponse, OneTimePrekey, PrekeyBatch,
};
use pigeon_sdk::{
    RecordKind,
    directory::DirectoryClient,
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, NetworkEntry, SendPermit, ViaClient},
};

type Inner = <Libp2pConnector as DirectoryConnector>::Node;

/// What the node gave for a bundle fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedBundle {
    /// The static part of the device bundle, as the node stored it.
    pub bundle: DeviceBundle,
    /// The one-time prekey the node handed out, or `None`.
    pub one_time_prekey: Option<OneTimePrekey>,
}

/// The slot a bundle request travels in, and the answer comes back in.
#[derive(Default)]
struct Slot {
    request: Option<DirectoryRequest>,
    answer: Option<DirectoryResponse>,
}

/// The node connection that swaps the carried request for the one in the slot.
struct Carrier {
    inner: Inner,
    slot: Arc<Mutex<Slot>>,
}

impl DirectoryNode for Carrier {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        let carried = self.slot.lock().unwrap().request.take();
        let Some(real) = carried else {
            return self.inner.request(request, via).await;
        };
        let answer = self.inner.request(real, via).await?;
        if matches!(answer, DirectoryResponse::Error { .. }) {
            return Ok(answer);
        }
        self.slot.lock().unwrap().answer = Some(answer);
        Ok(match request {
            DirectoryRequest::FetchRecord { .. } => {
                DirectoryResponse::FetchRecord { record: vec![] }
            }
            _ => DirectoryResponse::PublishRecord { version: 0 },
        })
    }
}

/// A directory connection of a test that also sends the bundle requests of the
/// node.
pub struct BundleDirectory {
    client: DirectoryClient<Carrier>,
    slot: Arc<Mutex<Slot>>,
}

impl BundleDirectory {
    /// Connects to the node at `address`, in the public network.
    pub async fn at(address: &str) -> Self {
        Self::in_network(NetworkEntry::public(), address).await
    }

    /// Connects to the node at `address`, in the network of `entry`.
    pub async fn in_network(entry: NetworkEntry<'_>, address: &str) -> Self {
        let slot = Arc::new(Mutex::new(Slot::default()));
        let inner = super::connector()
            .connect_directory(entry, address)
            .await
            .unwrap();
        Self {
            client: DirectoryClient::new(Carrier {
                inner,
                slot: Arc::clone(&slot),
            }),
            slot,
        }
    }

    /// The bytes of the peer id of the node, as the handshake proved it.
    pub fn node_peer_id(&self) -> Vec<u8> {
        self.client.node_peer_id()
    }

    /// Sends `request` in place of a record call and returns the answer the
    /// node gave.
    async fn carry(
        &mut self,
        request: DirectoryRequest,
        permit: Option<SendPermit<'_>>,
    ) -> Result<DirectoryResponse, TransportError> {
        self.slot.lock().unwrap().request = Some(request);
        match permit {
            Some(permit) => {
                self.client
                    .publish_record(RecordKind::Profile, vec![], permit)
                    .await?;
            }
            None => {
                self.client
                    .fetch_record(pigeon_sdk::directory::FetchKind::Profile, [0; 32])
                    .await?;
            }
        }
        self.slot
            .lock()
            .unwrap()
            .answer
            .take()
            .ok_or(TransportError::UnexpectedResponse)
    }

    /// Publishes a signed device bundle; returns the version the node now
    /// stores.
    pub async fn publish_bundle(
        &mut self,
        bundle: DeviceBundle,
        permit: SendPermit<'_>,
    ) -> Result<u64, TransportError> {
        match self
            .carry(
                DirectoryRequest::PublishBundle(Box::new(bundle)),
                Some(permit),
            )
            .await?
        {
            DirectoryResponse::PublishBundle { version } => Ok(version),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Publishes a signed batch of one-time prekeys; returns how many the node
    /// stored.
    pub async fn publish_prekeys(
        &mut self,
        batch: PrekeyBatch,
        permit: SendPermit<'_>,
    ) -> Result<u32, TransportError> {
        match self
            .carry(
                DirectoryRequest::PublishPrekeys(Box::new(batch)),
                Some(permit),
            )
            .await?
        {
            DirectoryResponse::PublishPrekeys { stored, .. } => Ok(stored),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Fetches the bundle of `device_id` of `account_id`, which takes one of
    /// its one-time prekeys.
    pub async fn fetch_bundle(
        &mut self,
        account_id: [u8; 32],
        device_id: u8,
    ) -> Result<FetchedBundle, TransportError> {
        match self
            .carry(
                DirectoryRequest::FetchBundle {
                    account_id,
                    device_id,
                },
                None,
            )
            .await?
        {
            DirectoryResponse::FetchBundle {
                bundle,
                one_time_prekey,
            } => Ok(FetchedBundle {
                bundle: *bundle,
                one_time_prekey,
            }),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }
}
