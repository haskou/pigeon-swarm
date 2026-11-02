// SPDX-License-Identifier: AGPL-3.0-only
//! Typed calls of `/pigeon/directory/0` over a [`DirectoryNode`] connection
//! (ADR 0014 section 2.2): publish an identity record, a device bundle or a
//! batch of one-time prekeys, fetch a record, and fetch a device bundle.
//!
//! A refusal of the node (`ErrorResponse`) becomes
//! [`TransportError::DirectoryRefused`]; an answer of the wrong kind becomes
//! [`TransportError::UnexpectedResponse`]. Nothing here reads a key or checks
//! a signature: the records are signed by `pigeon-core` before they get here,
//! and the node verifies them (ADR 0014 section 2.5).

use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_proto::directory::{DeviceBundle, OneTimePrekey, PrekeyBatch};

use crate::{error::TransportError, port::DirectoryNode};

/// What the node reports about a batch of one-time prekeys it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrekeyReceipt {
    /// Keys now in the pool of the device on this node.
    pub stored: u32,
    /// Keys of the batch that the node did not add.
    pub rejected: u32,
}

/// What `FetchBundle` gave: the stored bundle and, only if the node handed one
/// out, a one-time prekey. Neither is verified here: `crate::peer` checks both
/// against the signed records of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedBundle {
    /// The static part of the device bundle, as the node stored it.
    pub bundle: DeviceBundle,
    /// The one-time prekey the node handed out and removed from its pool, or
    /// `None` (every reason for none looks the same, ADR 0014 section 2.11).
    pub one_time_prekey: Option<OneTimePrekey>,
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

    /// The connection, borrowed: a test that counts the requests a send made
    /// and goes on using the directory.
    #[cfg(test)]
    pub(crate) const fn node(&self) -> &N {
        &self.node
    }

    /// The connection, borrowed mutably: a test that changes what a double of
    /// the node serves between two requests.
    #[cfg(test)]
    pub(crate) const fn node_mut(&mut self) -> &mut N {
        &mut self.node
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

    /// Fetches the bundle of `device_id` of `account_id` and **consumes** one
    /// of its one-time prekeys on the node (ADR 0014 sections 2.6 and 2.7): a
    /// second call hands out another key, and a key that is fetched and not
    /// used is lost. Call it only when a session with that device is about to
    /// start, and not to look at a contact.
    ///
    /// The answer is unverified; use `crate::peer::resolve_peer`, which checks
    /// the signed records first and fetches the bundle last, so a record that
    /// fails costs no prekey.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it (for
    /// example `NotFound` or `Invalid`).
    pub async fn fetch_bundle(
        &mut self,
        account_id: [u8; 32],
        device_id: u8,
    ) -> Result<FetchedBundle, TransportError> {
        match self
            .send(DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            })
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

    fn stored_bundle() -> DeviceBundle {
        use pigeon_proto::directory::{KyberPrekey, SignedPrekey};
        let mut kyber_key = Box::new([0_u8; pigeon_proto::directory::limits::KYBER_PREKEY_BYTES]);
        kyber_key[0] = 0x08;
        DeviceBundle {
            account_id: [3; 32],
            device_id: 2,
            version: 5,
            registration_id: 9,
            identity_public_key: [4; 33],
            device_auth_public_key: [5; 33],
            signed_prekey: SignedPrekey {
                id: 1,
                public_key: [6; 33],
                signature: [7; 64],
            },
            kyber_prekey: KyberPrekey {
                id: 2,
                public_key: kyber_key,
                signature: [8; 64],
            },
            signature: [9; 64],
        }
    }

    #[tokio::test]
    async fn a_fetched_bundle_is_returned_with_its_one_time_prekey_for_the_asked_device() {
        let one_time = OneTimePrekey {
            id: 11,
            public_key: [2; 33],
        };
        let node = ScriptedNode::answering(vec![DirectoryResponse::FetchBundle {
            bundle: Box::new(stored_bundle()),
            one_time_prekey: Some(one_time),
        }]);
        let mut client = DirectoryClient::new(node);
        let fetched = client.fetch_bundle([3; 32], 2).await.unwrap();
        assert_eq!(fetched.bundle, stored_bundle());
        assert_eq!(fetched.one_time_prekey, Some(one_time));
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::FetchBundle {
                account_id: [3; 32],
                device_id: 2,
            }]
        );
    }

    #[tokio::test]
    async fn a_fetched_bundle_may_come_without_a_one_time_prekey() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::FetchBundle {
            bundle: Box::new(stored_bundle()),
            one_time_prekey: None,
        }]);
        let fetched = DirectoryClient::new(node)
            .fetch_bundle([3; 32], 2)
            .await
            .unwrap();
        assert_eq!(fetched.one_time_prekey, None);
    }

    #[tokio::test]
    async fn a_missing_bundle_is_a_refusal_that_names_not_found() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::error(ErrorCode::NotFound)]);
        let error = DirectoryClient::new(node)
            .fetch_bundle([3; 32], 2)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DirectoryRefused {
                code: ErrorCode::NotFound,
                current: None
            }
        );
    }

    #[tokio::test]
    async fn an_answer_of_the_wrong_kind_to_a_bundle_request_is_unexpected() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::PublishBundle { version: 1 }]);
        let error = DirectoryClient::new(node)
            .fetch_bundle([3; 32], 2)
            .await
            .unwrap_err();
        assert_eq!(error, TransportError::UnexpectedResponse);
    }

    #[tokio::test]
    async fn the_client_names_the_node_peer_id_of_its_connection() {
        let client = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
        assert_eq!(client.node_peer_id(), b"scripted node".to_vec());
    }
}
