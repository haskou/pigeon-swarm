// SPDX-License-Identifier: AGPL-3.0-only
//! The order of a first publication: a probe connection proves the node first, every record is
//! signed and kept after it is closed, so a slow build never holds an idle connection and a node
//! that is lost or is not the peer of its address costs nothing.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::{
    DeviceIdentity, DirectoryAs, ImpostorDirectories, MemoryDirectories, NoDirectories, TestClock,
    created_identity, node_at,
};
use pigeon_crypto::clock::MaybeSend;
use pigeon_crypto::{
    device::DeviceId,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    prekey_batch::VerifiedPrekeyBatch,
};
use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, ErrorCode as DirectoryErrorCode,
};
use pigeon_store::error::{PrekeyError, StoreError};

use crate::{
    directory::DirectoryClient,
    error::{SdkError, StoreCause, TransportError},
    port::DirectoryConnector,
    scripted::{MemoryDirectory, ScriptedNode},
    test_seed::publish_request,
};

fn request_at(index: u8, one_time_prekeys: usize) -> crate::PublishRequest {
    crate::PublishRequest {
        node_address: node_at(index),
        ..publish_request(one_time_prekeys)
    }
}

/// Everything a refused publication must leave untouched: no record, no drawn id, no node and
/// the witness of the creation, so the identity can publish again.
fn assert_nothing_spent(identity: &DeviceIdentity) {
    assert!(identity.published_records().unwrap().is_none());
    assert_eq!(identity.profile.used_prekey_ids().unwrap().len(), 0);
    assert_eq!(identity.profile.stored_node().unwrap(), None);
    assert!(identity.creation.is_some(), "the witness is kept");
    assert!(identity.can_sign_first_records());
}

/// A node that was not reached costs nothing: the same identity publishes at another node.
#[tokio::test]
async fn a_node_that_cannot_be_reached_costs_nothing_and_the_identity_publishes_elsewhere() {
    let mut created = created_identity();

    let refused = created
        .identity
        .publish(&NoDirectories, &request_at(1, 3), &TestClock)
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Transport(TransportError::TimedOut))
    ));
    assert_nothing_spent(&created.identity);
    let published = created
        .identity
        .publish(&MemoryDirectories, &request_at(2, 3), &TestClock)
        .await
        .unwrap();
    assert_eq!(published.one_time_prekeys_stored, 3);
}

/// A node that is reached by the probe and lost before the records are sent: the records are
/// signed and kept, and the witness is spent (the state of an interrupted first publication).
#[tokio::test]
async fn a_node_lost_between_the_two_connections_leaves_the_records_kept_and_the_witness_spent() {
    let mut created = created_identity();
    let flaky = FlakyDirectories {
        calls: AtomicUsize::new(0),
    };

    let refused = created
        .identity
        .publish(&flaky, &request_at(1, 3), &TestClock)
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Transport(TransportError::TimedOut))
    ));
    assert_eq!(flaky.calls.load(Ordering::SeqCst), 2);
    assert!(created.identity.published_records().unwrap().is_some());
    assert_eq!(created.identity.profile.used_prekey_ids().unwrap().len(), 3);
    assert!(created.identity.creation.is_none(), "the witness is spent");
    assert!(!created.identity.can_sign_first_records());
}

/// A node that refuses the `IdentityDoc` still came after the signature: the records are kept and
/// the witness is spent, so no second publication of this identity can succeed.
#[tokio::test]
async fn a_node_that_refuses_the_identity_doc_leaves_the_witness_spent() {
    let mut created = created_identity();
    let refusing =
        ScriptedNode::answering(vec![DirectoryResponse::error(DirectoryErrorCode::Stale)]);
    let mut directory = DirectoryClient::new(refusing);

    let refused = created
        .identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await;

    assert!(matches!(refused, Err(SdkError::Transport(_))));
    assert!(!created.identity.can_sign_first_records());
    let again = created
        .identity
        .publish(&MemoryDirectories, &request_at(2, 3), &TestClock)
        .await;
    // No second publish of this identity can succeed, at any node.
    assert!(matches!(
        again,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        ))))
    ));
}

/// A connector whose first connection succeeds and every later one fails.
struct FlakyDirectories {
    calls: AtomicUsize,
}

impl DirectoryConnector for FlakyDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        let address = address.to_owned();
        async move {
            if first {
                MemoryDirectories.connect_directory(&address).await
            } else {
                NoDirectories.connect_directory(&address).await
            }
        }
    }
}

#[tokio::test]
async fn a_node_address_that_names_no_peer_signs_and_keeps_nothing() {
    let mut created = created_identity();
    let request = crate::PublishRequest {
        node_address: "/ip4/10.0.0.1/tcp/4001".to_owned(),
        ..publish_request(3)
    };

    let published = created
        .identity
        .publish(&MemoryDirectories, &request, &TestClock)
        .await;

    assert!(matches!(
        published,
        Err(SdkError::Transport(TransportError::InvalidAddress))
    ));
    assert_nothing_spent(&created.identity);
}

#[tokio::test]
async fn a_node_that_proves_another_peer_than_its_address_gets_no_request_and_costs_nothing() {
    let mut created = created_identity();
    let requests = Arc::default();
    let impostor = ImpostorDirectories {
        requests: Arc::clone(&requests),
    };

    let published = created
        .identity
        .publish(&impostor, &request_at(1, 3), &TestClock)
        .await;

    assert!(matches!(
        published,
        Err(SdkError::Transport(TransportError::Connect(_)))
    ));
    assert_eq!(requests.load(Ordering::SeqCst), 0, "no request left");
    assert_nothing_spent(&created.identity);
}

/// The batch of a publication through a node is signed for the peer id that node proves.
#[tokio::test]
async fn publish_through_signs_the_batch_for_the_peer_id_of_its_connection() {
    let mut created = created_identity();
    let mut directory = DirectoryClient::new(DirectoryAs {
        inner: MemoryDirectory::default(),
        peer_id: b"the connected node".to_vec(),
        requests: Arc::default(),
    });

    created
        .identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await
        .unwrap();

    let node = directory.into_node();
    let [
        DirectoryRequest::PublishRecord { record: doc, .. },
        DirectoryRequest::PublishRecord { record: list, .. },
        ..,
        DirectoryRequest::PublishPrekeys(batch),
        _,
        _,
    ] = node.inner.requests.as_slice()
    else {
        panic!("unexpected requests: {:?}", node.inner.requests);
    };
    let account_id = created.identity.account.account_id().unwrap();
    let doc = VerifiedIdentityDoc::verify(doc, &account_id, None, None).unwrap();
    let list = VerifiedDeviceList::verify(list, doc.keys(), None).unwrap();
    let device = list.active_device(DeviceId::new(1).unwrap()).unwrap();
    assert!(VerifiedPrekeyBatch::verify_signature(batch, b"the connected node", &device).is_ok());
    assert!(VerifiedPrekeyBatch::verify_signature(batch, b"another node", &device).is_err());
}
