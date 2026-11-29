// SPDX-License-Identifier: AGPL-3.0-only
//! The product path against a stale node (ADR 0014 section 2.9 row 1, ADR 0011
//! section 2.6 "Freshness beyond R3"; finding F3 of SL-PS928, option B; closer
//! PS-925). A `Messenger` over a real profile and real records sends twice in one
//! open to a contact whose current list revokes a key, while the one node it
//! asks serves an older list that still shows the key active.
//!
//! What the test pins is the bound the residual row states, not a wish: the
//! send that meets a stale node still seals for the revoked key and delivers it
//! (the exposure, bounded to one copy per active device id of the stale list, at
//! most 127 of them); the next send, after the node serves the revoking list,
//! delivers nothing to the key. The product path asks for the list once per send,
//! so two sends are two list fetches, and the seal asks no second time. The same
//! node also shows that the product path records only the devices the fetched
//! list shows active, which is what confirms a sender on the receive side.

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use pigeon_crypto::{
    device::DeviceId, identity_records::device_list::RemoteDevice, mailbox_write_proof::PutSigner,
};
use pigeon_proto::directory::DirectoryResponse;
use pigeon_proto::mailbox_id::MailboxId;

use super::super::{
    revoked_support::{key_of, revoking_list, rows_of_key},
    *,
};
use crate::{
    ContactCard, Messenger, NodeRoles,
    error::{IntroSendError, TransportError},
    messenger::Delivery,
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

/// The directory of one node that every connection of the connector shares: what
/// the test publishes into it is what the next connection is served.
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

/// The class U side: takes a registration and holds no blob.
struct EmptyMailbox;

impl OwnMailboxNode for EmptyMailbox {
    fn register(
        &mut self,
        _record: &pigeon_crypto::mailbox_registration::MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &pigeon_crypto::mailbox_key::MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(Vec::new()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &pigeon_crypto::mailbox_key::MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

/// The class N side: takes every intro and records the device it was left for.
struct IntroQueues(Arc<Mutex<Vec<DeviceId>>>);

impl OutboundNode for IntroQueues {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl IntroNode for IntroQueues {
    fn send_intro(
        &mut self,
        device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        self.0.lock().unwrap().push(device.device_id());
        std::future::ready(Ok(()))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(Vec::new()))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _names: &pigeon_proto::mailbox_v1::IntroBlobNames,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

/// One node, reached by every connection of every class.
struct StaleNode {
    directory: Arc<Mutex<MemoryDirectory>>,
    introduced: Arc<Mutex<Vec<DeviceId>>>,
}

impl NodeConnector for StaleNode {
    type Own = EmptyMailbox;
    type Outbound = IntroQueues;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<EmptyMailbox, TransportError>> + Send {
        std::future::ready(Ok(EmptyMailbox))
    }

    fn connect_outbound(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<IntroQueues, TransportError>> + Send {
        std::future::ready(Ok(IntroQueues(Arc::clone(&self.introduced))))
    }
}

impl DirectoryConnector for StaleNode {
    type Node = SharedDirectory;

    fn connect_directory(
        &self,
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
        introduced: Arc::new(Mutex::new(Vec::new())),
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
    let (directory, introduced) = (
        Arc::clone(&stale_node.directory),
        Arc::clone(&stale_node.introduced),
    );
    let messenger = Messenger::new(stale_node, &alice.profile, clock()).unwrap();
    let address = format!("/ip4/10.0.0.1/tcp/4001/p2p/{}", libp2p::PeerId::random());
    let mut inbox = messenger
        .publish_inbox(
            &public(),
            &NodeRoles::choose(std::slice::from_ref(&address)).unwrap(),
        )
        .await
        .unwrap();
    let card = ContactCard::new(&bob.account_id(), &[address]).unwrap();
    // The node also holds what the earlier open asked (its send fetched the
    // records and a bundle): only the requests of this open are counted.
    let (lists_before, bundles_before) = (lists_asked(&directory), bundles_asked(&directory));

    // The node is stale: the revoked key is sealed for and delivered.
    let exposed = messenger
        .send(&mut inbox, &card, &public(), b"to a revoked key")
        .await
        .unwrap();

    assert_eq!(
        exposed.devices(),
        &[(bob.account.device_id(), Delivery::Intro)]
    );
    assert_eq!(*introduced.lock().unwrap(), [bob.account.device_id()]);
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
    // same open delivers nothing to it.
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let mut publisher = DirectoryClient::new(SharedDirectory(Arc::clone(&directory)));
    publisher
        .publish_record(
            RecordKind::DeviceList,
            revoking,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    let after = messenger
        .send(&mut inbox, &card, &public(), b"after the revocation")
        .await
        .unwrap();

    assert!(after.devices().is_empty(), "{:?}", after.devices());
    assert_eq!(
        introduced.lock().unwrap().len(),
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
    let introduced = Arc::clone(&node.introduced);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let address = format!("/ip4/10.0.0.1/tcp/4001/p2p/{}", libp2p::PeerId::random());
    let mut inbox = messenger
        .publish_inbox(
            &public(),
            &NodeRoles::choose(std::slice::from_ref(&address)).unwrap(),
        )
        .await
        .unwrap();
    let card = ContactCard::new(&bob.account_id(), &[address]).unwrap();

    let report = messenger
        .send(&mut inbox, &card, &public(), b"to a revoked key")
        .await
        .unwrap();

    assert!(report.devices().is_empty(), "{:?}", report.devices());
    assert!(introduced.lock().unwrap().is_empty());
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_none(),
        "the device the fetched list revokes is not recorded"
    );
}
