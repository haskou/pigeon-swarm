// SPDX-License-Identifier: AGPL-3.0-only
//! The handle calls of a [`NetworkDirectory`]: publish an entry under a key, look
//! up a full-handle key and read a page of a name key (spec 3.6.4). A descendant of
//! `directory`, so it reaches the one `send` that makes a `ViaClient`.
//!
//! The requests name no network: the connection does (ADR 0038 section 2.1). A call
//! for another network than the one the connection is in is refused here, before a
//! byte leaves, so no key of a private network reaches the directory of another one.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, HandlePublishOutcome};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::DirectoryClient;
use crate::error::TransportError;
use crate::port::{DirectoryConnector, DirectoryNode, NetworkEntry, SendPermit};
use crate::profile::username::{HandlesPage, UsernameNode};

/// A call names another network than the one its connection is in.
#[derive(Debug, thiserror::Error)]
#[error("the connection is in another network than the one of the call")]
struct AnotherNetwork;

/// The directory of one node in one network, on the connection that was opened for it.
pub struct NetworkDirectory<N: DirectoryNode> {
    directory: DirectoryClient<N>,
    network: NetworkId,
}

impl<N: DirectoryNode> NetworkDirectory<N> {
    /// Opens a connection of class N to the node at `address` in the network of `entry`.
    ///
    /// # Errors
    /// The errors of the connector.
    pub async fn open<C: DirectoryConnector<Node = N>>(
        connector: &C,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self, TransportError> {
        let network = entry.network().as_proto().clone();
        let node = connector.connect_directory(entry, address).await?;
        Ok(Self {
            directory: DirectoryClient::new(node),
            network,
        })
    }

    /// The directory, when it is the one of `network`.
    fn of(&mut self, network: &NetworkId) -> Result<&mut DirectoryClient<N>, TransportError> {
        if self.network != *network {
            return Err(TransportError::request(AnotherNetwork));
        }
        Ok(&mut self.directory)
    }
}

impl<N: DirectoryNode> UsernameNode for NetworkDirectory<N> {
    async fn publish_handle(
        &mut self,
        kind: IndexKind,
        network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
        record: &[u8],
        _permit: SendPermit<'_>,
    ) -> Result<HandlePublishOutcome, TransportError> {
        let request = DirectoryRequest::PublishHandle {
            index_kind: kind.into(),
            index_key,
            record: record.to_vec(),
        };
        match self.of(network)?.send(request).await? {
            DirectoryResponse::PublishHandle(outcome) => Ok(outcome),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    async fn lookup_handle(
        &mut self,
        network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let request = DirectoryRequest::LookupHandle { index_key };
        match self.of(network)?.send(request).await? {
            DirectoryResponse::FetchHandles { records, .. } => Ok(records),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    async fn search_handles(
        &mut self,
        network: &NetworkId,
        name_key: [u8; HANDLE_INDEX_KEY_BYTES],
        after: Option<[u8; ACCOUNT_ID_BYTES]>,
    ) -> Result<HandlesPage, TransportError> {
        let request = DirectoryRequest::SearchHandles {
            name_key,
            after_account_id: after,
        };
        match self.of(network)?.send(request).await? {
            DirectoryResponse::FetchHandles {
                records,
                next_after,
                key_capacity,
            } => Ok(HandlesPage {
                records,
                next_after,
                key_capacity,
            }),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use pigeon_proto::directory::{HandleIndexKind, HandleRefusedStep};

    use super::*;
    use crate::directory::ViaClient;

    /// A node that records the last request and answers `answer` to every one.
    struct Answering {
        answer: DirectoryResponse,
        last: Option<DirectoryRequest>,
    }

    impl DirectoryNode for Answering {
        fn node_peer_id(&self) -> Vec<u8> {
            Vec::new()
        }

        fn request(
            &mut self,
            request: DirectoryRequest,
            _via: &ViaClient,
        ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
            self.last = Some(request);
            std::future::ready(Ok(self.answer.clone()))
        }
    }

    fn client(answer: DirectoryResponse) -> NetworkDirectory<Answering> {
        NetworkDirectory {
            directory: DirectoryClient::new(Answering { answer, last: None }),
            network: network(),
        }
    }

    fn network() -> NetworkId {
        NetworkId::new(b"net".to_vec()).unwrap()
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn a_publish_sends_the_record_under_its_key_and_returns_the_typed_answer() {
        for outcome in [
            HandlePublishOutcome::Stored { version: 2 },
            HandlePublishOutcome::KeyFull,
            HandlePublishOutcome::Refused(HandleRefusedStep::Signature),
        ] {
            let mut directory = client(DirectoryResponse::PublishHandle(outcome));
            let answer = block_on(directory.publish_handle(
                IndexKind::Name,
                &network(),
                [7; 32],
                b"record",
                SendPermit::for_test(),
            ));
            assert_eq!(answer.unwrap(), outcome);
            assert!(matches!(
                directory.directory.node().last.as_ref(),
                Some(DirectoryRequest::PublishHandle {
                    index_kind: HandleIndexKind::Name,
                    index_key,
                    record,
                    ..
                }) if *index_key == [7; 32] && record == b"record"
            ));
        }
    }

    #[test]
    fn a_lookup_returns_the_records_of_the_page() {
        let mut directory = client(DirectoryResponse::FetchHandles {
            records: vec![b"one".to_vec(), b"two".to_vec()],
            next_after: None,
            key_capacity: 8,
        });
        let records = block_on(directory.lookup_handle(&network(), [9; 32])).unwrap();
        assert_eq!(records, [b"one".to_vec(), b"two".to_vec()]);
        assert!(matches!(
            directory.directory.node().last.as_ref(),
            Some(DirectoryRequest::LookupHandle { index_key, .. }) if *index_key == [9; 32]
        ));
    }

    #[test]
    fn a_search_carries_the_cursor_and_returns_the_next_one() {
        let mut directory = client(DirectoryResponse::FetchHandles {
            records: vec![b"one".to_vec()],
            next_after: Some([4; 32]),
            key_capacity: 16,
        });
        let page = block_on(directory.search_handles(&network(), [3; 32], Some([2; 32]))).unwrap();
        assert_eq!(page.records, [b"one".to_vec()]);
        assert_eq!(page.next_after, Some([4; 32]));
        assert_eq!(page.key_capacity, 16);
        assert!(matches!(
            directory.directory.node().last.as_ref(),
            Some(DirectoryRequest::SearchHandles { name_key, after_account_id, .. })
                if *name_key == [3; 32] && *after_account_id == Some([2; 32])
        ));
    }

    #[test]
    fn an_answer_of_another_kind_is_an_unexpected_response() {
        let mut directory = client(DirectoryResponse::PublishRecord { version: 1 });
        assert!(matches!(
            block_on(directory.publish_handle(
                IndexKind::FullHandle,
                &network(),
                [1; 32],
                b"r",
                SendPermit::for_test()
            )),
            Err(TransportError::UnexpectedResponse)
        ));
        assert!(matches!(
            block_on(directory.lookup_handle(&network(), [1; 32])),
            Err(TransportError::UnexpectedResponse)
        ));
        assert!(matches!(
            block_on(directory.search_handles(&network(), [1; 32], None)),
            Err(TransportError::UnexpectedResponse)
        ));
    }

    #[test]
    fn a_call_for_another_network_is_refused_and_nothing_is_sent() {
        let mut directory = client(DirectoryResponse::FetchHandles {
            records: Vec::new(),
            next_after: None,
            key_capacity: 8,
        });
        for other in [
            NetworkId::public(),
            NetworkId::new(b"net2".to_vec()).unwrap(),
        ] {
            let published = block_on(directory.publish_handle(
                IndexKind::Name,
                &other,
                [1; 32],
                b"r",
                SendPermit::for_test(),
            ));
            assert!(matches!(published, Err(TransportError::Request(_))));
            let found = block_on(directory.lookup_handle(&other, [1; 32]));
            assert!(matches!(found, Err(TransportError::Request(_))));
            let page = block_on(directory.search_handles(&other, [1; 32], None));
            assert!(matches!(page, Err(TransportError::Request(_))));
        }
        assert!(directory.directory.node().last.is_none());
    }
}
