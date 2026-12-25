// SPDX-License-Identifier: AGPL-3.0-only
//! The handle calls of a [`DirectoryClient`]: publish an entry under a key, look
//! up a full-handle key and read a page of a name key (spec 3.6.4). A descendant of
//! `directory`, so it reaches the one `send` that makes a `ViaClient`.
//!
//! The requests name no network: the connection does (ADR 0038 section 2.1), and
//! this one opened none, so it is in the public network. Until a client opens
//! networks, the `network` of the three calls does not reach the node: for another
//! network than `public` a read returns what the public directory holds under the
//! key, none of it signed for that network, and a publish is refused, because the
//! entry is signed for the other one.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, HandlePublishOutcome};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::DirectoryClient;
use crate::error::TransportError;
use crate::port::{DirectoryNode, SendPermit};
use crate::profile::username::{HandlesPage, UsernameNode};

impl<N: DirectoryNode> UsernameNode for DirectoryClient<N> {
    /// Publishes in the public network. The node refuses a `record` that is signed for
    /// another one, whatever `_network` says.
    async fn publish_handle(
        &mut self,
        kind: IndexKind,
        _network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
        record: &[u8],
        _permit: SendPermit<'_>,
    ) -> Result<HandlePublishOutcome, TransportError> {
        let request = DirectoryRequest::PublishHandle {
            index_kind: kind.into(),
            index_key,
            record: record.to_vec(),
        };
        match self.send(request).await? {
            DirectoryResponse::PublishHandle(outcome) => Ok(outcome),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Reads the public network, whatever `_network` says: the caller checks the network of each
    /// record.
    async fn lookup_handle(
        &mut self,
        _network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let request = DirectoryRequest::LookupHandle { index_key };
        match self.send(request).await? {
            DirectoryResponse::FetchHandles { records, .. } => Ok(records),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Reads the public network, whatever `_network` says: the caller checks the network of each
    /// record.
    async fn search_handles(
        &mut self,
        _network: &NetworkId,
        name_key: [u8; HANDLE_INDEX_KEY_BYTES],
        after: Option<[u8; ACCOUNT_ID_BYTES]>,
    ) -> Result<HandlesPage, TransportError> {
        let request = DirectoryRequest::SearchHandles {
            name_key,
            after_account_id: after,
        };
        match self.send(request).await? {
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

    fn client(answer: DirectoryResponse) -> DirectoryClient<Answering> {
        DirectoryClient::new(Answering { answer, last: None })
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
                directory.node().last.as_ref(),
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
            directory.node().last.as_ref(),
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
            directory.node().last.as_ref(),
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
}
