// SPDX-License-Identifier: AGPL-3.0-only
//! The order of a first publication: a probe connection proves the node first, every record is
//! signed and kept after it is closed, so a slow build never holds an idle connection and a node
//! that is lost or is not the peer of its address costs nothing.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use super::{DeviceIdentity, TestClock, created_identity, reopened_profile_at};
use pigeon_crypto::clock::MaybeSend;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    prekey_batch::VerifiedPrekeyBatch,
};
use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, ErrorCode as DirectoryErrorCode,
};
use pigeon_store::error::{PrekeyError, StoreError};

use crate::{
    directory::{DirectoryClient, ViaClient},
    error::{SdkError, StoreCause, TransportError},
    linking_code::check_node_address,
    port::{DirectoryConnector, DirectoryNode},
    scripted::{MemoryDirectory, ScriptedNode},
    test_seed::publish_request,
};

/// A fresh in-memory directory that proves `peer_id` and counts its requests in `requests`.
struct DirectoryAs {
    inner: MemoryDirectory,
    peer_id: Vec<u8>,
    requests: Arc<AtomicUsize>,
}

impl DirectoryNode for DirectoryAs {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.inner.request(request, via)
    }
}

/// A connector whose every node is a fresh in-memory directory that proves the peer id of the
/// address it was connected at, as a connection does.
struct MemoryDirectories;

impl MemoryDirectories {
    /// A fresh node that proves the peer id of `address`.
    fn node_for(address: &str) -> DirectoryAs {
        let (_, peer_id) = check_node_address(address).expect("a node address");
        DirectoryAs {
            inner: MemoryDirectory::default(),
            peer_id: peer_id.to_bytes(),
            requests: Arc::default(),
        }
    }
}

impl DirectoryConnector for MemoryDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        std::future::ready(Ok(Self::node_for(address)))
    }
}

/// A connector whose node proves another peer id than the address names, and counts what it is
/// asked in `requests`.
struct ImpostorDirectories {
    requests: Arc<AtomicUsize>,
}

impl DirectoryConnector for ImpostorDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        std::future::ready(Ok(DirectoryAs {
            inner: MemoryDirectory::default(),
            peer_id: b"another node".to_vec(),
            requests: Arc::clone(&self.requests),
        }))
    }
}

/// A connector that reaches no node.
struct NoDirectories;

impl DirectoryConnector for NoDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

fn node_at(index: u8) -> String {
    format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(index)
    )
}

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
    assert!(identity.creation.is_some(), "the witness is kept");
}

/// What the profile file held when a connection was opened, read through a second handle of the
/// file: how many connections were open, the ids drawn and whether records were kept.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    connections_open: usize,
    ids_used: usize,
    records_kept: bool,
}

/// A connection that counts itself out of `open` when it is closed.
struct Counted {
    inner: DirectoryAs,
    open: Arc<AtomicUsize>,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::SeqCst);
    }
}

impl DirectoryNode for Counted {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        self.inner.request(request, via)
    }
}

/// A connector that reads the profile file of the identity at every connect and counts the
/// connections that are still open.
struct Watching {
    database: std::path::PathBuf,
    seed: String,
    account: AccountId,
    open: Arc<AtomicUsize>,
    seen: Mutex<Vec<Seen>>,
}

impl DirectoryConnector for Watching {
    type Node = Counted;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Counted, TransportError>> + MaybeSend {
        let profile = reopened_profile_at(&self.database, &self.seed).unwrap();
        self.seen.lock().unwrap().push(Seen {
            connections_open: self.open.load(Ordering::SeqCst),
            ids_used: profile.used_prekey_ids().unwrap().len(),
            records_kept: profile
                .published_records_crypto(&self.account)
                .unwrap()
                .is_some(),
        });
        self.open.fetch_add(1, Ordering::SeqCst);
        let connection = Counted {
            inner: MemoryDirectories::node_for(address),
            open: Arc::clone(&self.open),
        };
        std::future::ready(Ok(connection))
    }
}

/// The order of the work against the connections: the probe sees nothing drawn and nothing kept,
/// is closed before the records are built, and the connection that sends opens after the ids are
/// claimed and the records kept, with no other connection open.
#[tokio::test]
async fn nothing_is_drawn_signed_or_kept_while_a_connection_is_open() {
    let mut created = created_identity();
    let watching = Watching {
        database: created.database_path(),
        seed: created.seed.clone(),
        account: created.identity.account.account_id().unwrap(),
        open: Arc::default(),
        seen: Mutex::default(),
    };

    created
        .identity
        .publish(&watching, &request_at(1, 3), &TestClock)
        .await
        .unwrap();

    assert_eq!(
        *watching.seen.lock().unwrap(),
        [
            Seen {
                connections_open: 0,
                ids_used: 0,
                records_kept: false
            },
            Seen {
                connections_open: 0,
                ids_used: 3,
                records_kept: true
            },
        ],
        "the probe is closed before the work, and the work is done before the second connection"
    );
    assert_eq!(watching.open.load(Ordering::SeqCst), 0);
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
    assert!(created.identity.creation.is_none(), "the witness is spent");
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

/// A connector whose first connection proves the peer id of the address and every later one
/// another peer id, and counts the requests its nodes are asked in `requests`: the probe passes
/// and the connection that sends is the impostor.
struct ImpostorAfterTheProbe {
    calls: AtomicUsize,
    requests: Arc<AtomicUsize>,
}

impl DirectoryConnector for ImpostorAfterTheProbe {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        let mut node = MemoryDirectories::node_for(address);
        if self.calls.fetch_add(1, Ordering::SeqCst) > 0 {
            node.peer_id = b"another node".to_vec();
        }
        node.requests = Arc::clone(&self.requests);
        std::future::ready(Ok(node))
    }
}

/// The connection that sends proves the peer id of the address again: a node that passes the probe
/// and is replaced by another on the second dial gets no request. The records are kept and the
/// witness is spent, as for a node lost between the two connections.
#[tokio::test]
async fn a_node_that_proves_another_peer_on_the_second_connection_gets_no_request() {
    let mut created = created_identity();
    let requests = Arc::default();
    let connector = ImpostorAfterTheProbe {
        calls: AtomicUsize::new(0),
        requests: Arc::clone(&requests),
    };

    let published = created
        .identity
        .publish(&connector, &request_at(1, 3), &TestClock)
        .await;

    assert!(matches!(
        published,
        Err(SdkError::Transport(TransportError::Connect(_)))
    ));
    assert_eq!(connector.calls.load(Ordering::SeqCst), 2);
    assert_eq!(requests.load(Ordering::SeqCst), 0, "no request left");
    assert!(created.identity.published_records().unwrap().is_some());
    assert_eq!(created.identity.profile.used_prekey_ids().unwrap().len(), 3);
    assert!(created.identity.creation.is_none(), "the witness is spent");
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
