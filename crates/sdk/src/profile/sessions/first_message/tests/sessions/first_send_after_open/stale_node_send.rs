// SPDX-License-Identifier: AGPL-3.0-only
//! The product path against a stale node (ADR 0014 section 2.9 row 1, ADR 0011
//! section 2.6 "Freshness beyond R3", option B). A `Messenger` over a real
//! profile and real records sends twice in one open to a contact whose current
//! list revokes a key, while the one node it asks serves an older list that
//! still shows the key active.
//!
//! What the test pins is the bound the residual row states, not a wish: the
//! send that meets a stale node still seals for the revoked key and delivers it
//! (the exposure, bounded to one copy per active device id of the stale list,
//! at most 127 of them); the next send, after the node serves the revoking
//! list, delivers nothing to the key. The product path asks for the list once
//! per send, so two sends are two list fetches, and the seal asks no second
//! time. The same node also shows that the product path records only the
//! devices the fetched list shows active, which is what confirms a sender on
//! the receive side.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::identifiers::NetworkId as SdkNetworkId;
use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use pigeon_proto::directory::DirectoryResponse;

use super::super::{
    revoked_support::{key_of, revoking_list, rows_of_key},
    *,
};
use crate::{
    ContactCard, Messenger, NodeRoles,
    error::TransportError,
    messenger::Delivery,
    port::{DirectoryConnector, DirectoryNode, NodeConnector, ViaClient},
    test_support::mesh::Mesh,
};

/// The directory of one node that every connection of the connector shares: what
/// the test publishes into it is what the next connection is served.
///
/// Stays a hand double: it serves back what is published into one shared
/// `MemoryDirectory`, so a publish changes the next fetch; `Mesh` keeps no
/// publish.
struct SharedDirectory(Arc<Mutex<MemoryDirectory>>);

/// Runs `future`, which a [`MemoryDirectory`] answer always is ready, to its
/// output.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the directory double waited"),
    }
}

impl DirectoryNode for SharedDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        b"the stale node".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let answer = ready(self.0.lock().unwrap().request(request, via));
        std::future::ready(answer)
    }
}

/// One node, reached by every connection of every class: the directory of the
/// records the test publishes into, and the mesh that takes the registrations
/// and the intros.
struct StaleNode {
    directory: Arc<Mutex<MemoryDirectory>>,
    mesh: Mesh,
}

impl NodeConnector for StaleNode {
    type Own = <Mesh as NodeConnector>::Own;
    type Outbound = <Mesh as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send {
        self.mesh.connect_own(network, address)
    }

    fn connect_outbound(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.mesh.connect_outbound(entry, address)
    }
}

impl DirectoryConnector for StaleNode {
    type Node = SharedDirectory;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<SharedDirectory, TransportError>> + Send {
        std::future::ready(Ok(SharedDirectory(Arc::clone(&self.directory))))
    }
}

/// How many requests of the shared directory satisfy `wanted`.
fn asked(directory: &Arc<Mutex<MemoryDirectory>>, wanted: fn(&DirectoryRequest) -> bool) -> usize {
    directory
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| wanted(request))
        .count()
}

fn lists_asked(directory: &Arc<Mutex<MemoryDirectory>>) -> usize {
    asked(directory, |request| {
        matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        )
    })
}

fn bundles_asked(directory: &Arc<Mutex<MemoryDirectory>>) -> usize {
    asked(directory, |request| {
        matches!(request, DirectoryRequest::FetchBundle { .. })
    })
}

/// The node that served `bob`'s records so far, as the one node of a
/// [`Messenger`]: every connection reaches it.
fn the_node_of(bob: &mut Party) -> StaleNode {
    let node = std::mem::replace(
        &mut bob.served,
        DirectoryClient::new(MemoryDirectory::default()),
    )
    .into_node();
    StaleNode {
        directory: Arc::new(Mutex::new(node)),
        mesh: Mesh::default(),
    }
}

#[tokio::test]
async fn a_stale_node_lets_a_send_reach_a_revoked_key_until_it_serves_the_revoking_list() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Alice holds a `0x02` row for Bob's key from an earlier open, and the node
    // serves the list that still shows the key active.
    send(&alice, &mut bob, b"an earlier open").await.unwrap();
    alice.restart();
    let stale_node = the_node_of(&mut bob);
    let (directory, mesh) = (Arc::clone(&stale_node.directory), stale_node.mesh.clone());
    let messenger = Messenger::new(stale_node, &alice.profile, clock()).unwrap();
    let address = format!(
        "/ip4/10.0.0.1/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(1)
    );
    let mut inbox = messenger
        .publish_inbox(
            &SdkNetworkId::from_proto(public()),
            &NodeRoles::choose(std::slice::from_ref(&address)).unwrap(),
        )
        .await
        .unwrap();
    let card = ContactCard::new_crypto(&bob.account_id(), &[address]).unwrap();
    // The node also holds what the earlier open asked (its send fetched the
    // records and a bundle): only the requests of this open are counted.
    let (lists_before, bundles_before) = (lists_asked(&directory), bundles_asked(&directory));

    // The node is stale: the revoked key is sealed for and delivered.
    let exposed = messenger
        .send(
            &mut inbox,
            &card,
            &SdkNetworkId::from_proto(public()),
            b"to a revoked key",
        )
        .await
        .unwrap();

    assert_eq!(
        exposed.devices(),
        &[(
            SdkDeviceId::from_crypto(bob.account.device_id()),
            Delivery::Intro
        )]
    );
    assert_eq!(
        mesh.intro_recipients(),
        [(*bob.account_id().as_bytes(), bob.account.device_id().get())]
    );
    assert_eq!(
        lists_asked(&directory) - lists_before,
        1,
        "one list fetch for the send"
    );
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_some(),
        "the device the fetched list shows active is recorded"
    );

    // The node now serves the list that revokes the key: the next send of the
    // same open is refused, with the list kept so the revocation is learned.
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let mut publisher = DirectoryClient::new(SharedDirectory(Arc::clone(&directory)));
    publisher
        .publish_record_proto(
            RecordKind::DeviceList,
            revoking,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    let after = messenger
        .send(
            &mut inbox,
            &card,
            &SdkNetworkId::from_proto(public()),
            b"after the revocation",
        )
        .await;

    assert!(
        matches!(after, Err(crate::error::SdkError::NoActiveDevice)),
        "a list with no active device is an error, not an empty report: {after:?}"
    );
    assert_eq!(
        mesh.intro_recipients().len(),
        1,
        "nothing more was delivered"
    );
    assert_eq!(
        lists_asked(&directory) - lists_before,
        2,
        "one list fetch per send"
    );
    assert_eq!(bundles_asked(&directory), bundles_before, "no bundle");
    assert_eq!(
        rows_of_key(&alice, &bob.account_id(), &key_of(&bob)),
        Vec::<String>::new(),
        "the revocation took the rows of the key"
    );
}

/// The product path records only what the fetched list shows active (ADR 0002
/// section 2.10, R7 receive side): a restored profile whose held list still
/// shows Bob's key, at a node that serves the list revoking it, sends nothing
/// and confirms no sender of that key.
#[tokio::test]
async fn a_product_send_whose_list_revokes_the_device_confirms_none_of_its_messages() {
    let (alice, mut bob) = super::restored_before_a_revocation().await;
    let node = the_node_of(&mut bob);
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let address = format!(
        "/ip4/10.0.0.1/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(1)
    );
    let mut inbox = messenger
        .publish_inbox(
            &SdkNetworkId::from_proto(public()),
            &NodeRoles::choose(std::slice::from_ref(&address)).unwrap(),
        )
        .await
        .unwrap();
    let card = ContactCard::new_crypto(&bob.account_id(), &[address]).unwrap();

    let refused = messenger
        .send(
            &mut inbox,
            &card,
            &SdkNetworkId::from_proto(public()),
            b"to a revoked key",
        )
        .await;

    assert!(
        matches!(refused, Err(crate::error::SdkError::NoActiveDevice)),
        "{refused:?}"
    );
    assert_eq!(mesh.intro_attempts(), 0, "no intro was sent");
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_none(),
        "the device the fetched list revokes is not recorded"
    );
}
