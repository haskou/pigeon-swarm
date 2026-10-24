// SPDX-License-Identifier: AGPL-3.0-only
//! Typed calls of `/pigeon/directory/0` over a [`DirectoryNode`] connection
//! (ADR 0014 section 2.2): publish an identity record, a device bundle or a
//! batch of one-time prekeys, and fetch a record.
//!
//! A refusal of the node (`ErrorResponse`) becomes
//! [`TransportError::DirectoryRefused`]; an answer of the wrong kind becomes
//! [`TransportError::UnexpectedResponse`]. Nothing here reads a key or checks
//! a signature: the records are signed by `pigeon-core` before they get here,
//! and the node verifies them (ADR 0014 section 2.5).

use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};

use crate::{error::TransportError, port::DirectoryNode};

/// What the node reports about a batch of one-time prekeys it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrekeyReceipt {
    /// Keys now in the pool of the device on this node.
    pub stored: u32,
    /// Keys of the batch that the node did not add.
    pub rejected: u32,
}

/// The directory of one node, reached through `N`.
pub struct DirectoryClient<N: DirectoryNode> {
    node: N,
}

impl<N: DirectoryNode> DirectoryClient<N> {
    /// Wraps an open connection.
    pub const fn new(node: N) -> Self {
        Self { node }
    }

    /// The connection, for a test that inspects what it received.
    #[cfg(test)]
    pub(crate) fn into_node(self) -> N {
        self.node
    }

    /// The bytes of the peer id of the node, as the handshake proved it: the
    /// id a prekey batch is signed for.
    pub fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    /// Sends `request`; an `ErrorResponse` becomes an error.
    async fn send(
        &mut self,
        request: DirectoryRequest,
    ) -> Result<DirectoryResponse, TransportError> {
        match self.node.request(request).await? {
            DirectoryResponse::Error { code, current } => {
                Err(TransportError::DirectoryRefused { code, current })
            }
            response => Ok(response),
        }
    }

    /// Publishes a signed `IdentityDoc`, `DeviceList` or `Profile`; returns the
    /// version the node now stores.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub async fn publish_record(
        &mut self,
        kind: RecordKind,
        record: Vec<u8>,
    ) -> Result<u64, TransportError> {
        match self
            .send(DirectoryRequest::PublishRecord { kind, record })
            .await?
        {
            DirectoryResponse::PublishRecord { version } => Ok(version),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Fetches the stored bytes of the record of `kind` of `account_id`.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it (for
    /// example `NotFound`).
    pub async fn fetch_record(
        &mut self,
        kind: RecordKind,
        account_id: [u8; 32],
    ) -> Result<Vec<u8>, TransportError> {
        match self
            .send(DirectoryRequest::FetchRecord { kind, account_id })
            .await?
        {
            DirectoryResponse::FetchRecord { record } => Ok(record),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Publishes a signed device bundle; returns the version the node now stores.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub async fn publish_bundle(&mut self, bundle: DeviceBundle) -> Result<u64, TransportError> {
        match self
            .send(DirectoryRequest::PublishBundle(Box::new(bundle)))
            .await?
        {
            DirectoryResponse::PublishBundle { version } => Ok(version),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Publishes a signed batch of one-time prekeys for this node.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub async fn publish_prekeys(
        &mut self,
        batch: PrekeyBatch,
    ) -> Result<PrekeyReceipt, TransportError> {
        match self
            .send(DirectoryRequest::PublishPrekeys(Box::new(batch)))
            .await?
        {
            DirectoryResponse::PublishPrekeys { stored, rejected } => {
                Ok(PrekeyReceipt { stored, rejected })
            }
            _ => Err(TransportError::UnexpectedResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_net::directory::ErrorCode;

    use super::*;
    use crate::scripted::ScriptedNode;

    #[tokio::test]
    async fn a_published_record_reports_the_stored_version() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::PublishRecord { version: 3 }]);
        let mut client = DirectoryClient::new(node);
        let version = client
            .publish_record(RecordKind::IdentityDoc, vec![1, 2, 3])
            .await
            .unwrap();
        assert_eq!(version, 3);
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::PublishRecord {
                kind: RecordKind::IdentityDoc,
                record: vec![1, 2, 3],
            }]
        );
    }

    #[tokio::test]
    async fn a_refusal_of_the_node_is_an_error_that_names_the_code() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::error(
            ErrorCode::RegistrationClosed,
        )]);
        let mut client = DirectoryClient::new(node);
        let error = client
            .publish_record(RecordKind::IdentityDoc, vec![1])
            .await
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DirectoryRefused {
                code: ErrorCode::RegistrationClosed,
                current: None
            }
        );
    }

    #[tokio::test]
    async fn a_stale_refusal_carries_the_floor_of_the_node() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::stale(4)]);
        let mut client = DirectoryClient::new(node);
        let error = client
            .publish_record(RecordKind::DeviceList, vec![1])
            .await
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DirectoryRefused {
                code: ErrorCode::Stale,
                current: Some(4)
            }
        );
    }

    #[tokio::test]
    async fn an_answer_of_the_wrong_kind_is_unexpected() {
        let node =
            ScriptedNode::answering(vec![DirectoryResponse::FetchRecord { record: vec![9] }]);
        let mut client = DirectoryClient::new(node);
        let error = client
            .publish_record(RecordKind::IdentityDoc, vec![1])
            .await
            .unwrap_err();
        assert_eq!(error, TransportError::UnexpectedResponse);
    }

    #[tokio::test]
    async fn a_fetched_record_is_returned_as_the_node_stored_it() {
        let node =
            ScriptedNode::answering(vec![DirectoryResponse::FetchRecord { record: vec![5, 6] }]);
        let mut client = DirectoryClient::new(node);
        let record = client
            .fetch_record(RecordKind::DeviceList, [8; 32])
            .await
            .unwrap();
        assert_eq!(record, vec![5, 6]);
    }

    #[tokio::test]
    async fn the_client_names_the_node_peer_id_of_its_connection() {
        let client = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
        assert_eq!(client.node_peer_id(), b"scripted node".to_vec());
    }
}
