// SPDX-License-Identifier: AGPL-3.0-only
//! What the profile writes to the local chat history when a real message is opened or sent: real
//! profiles (`SQLCipher` files, Argon2id), real libsignal sessions and signed records; the only
//! doubles are the directory connection and the mesh of the nodes.
//!
//! Received: the text of a message whose sender this open confirmed is stored once, under the
//! account of the confirmed sender; a message that fails a check, one with no confirmed sender, a
//! control message and a message of an own device store nothing. A write that fails still hands
//! the text out, with the error beside it. Sent: `Messenger::send` stores a text once, after some
//! device took it, and a send that placed nothing or a grant-only `accept` stores nothing.
//! "Once per opened blob" when an unread outcome is parked again is proved where the parking is:
//! `an_outcome_that_was_given_back_is_returned_again_once_and_confirmed_after_that` in
//! `messenger/receiver/tests/handout.rs` (the blob is opened once, and the write is part of the
//! open).

use std::{
    future::Future,
    sync::{Arc, Mutex},
};

use pigeon_proto::directory::DirectoryResponse;
use pigeon_store::{error::StoreError, history::Direction};

use super::{
    own_support::{sibling_send, siblings},
    revoked_support::revoking_list,
    *,
};
use crate::{
    ContactCard, Messenger, NodeRoles,
    error::TransportError,
    messenger::Delivery,
    port::{DirectoryConnector, DirectoryNode, NodeConnector, ViaClient},
    profile::{HistoryWriteError, history::fault_hook},
    test_mesh::Mesh,
};

/// The texts and directions of the conversation `owner` holds with `peer`, newest first.
fn conversation(owner: &Party, peer: &Party) -> Vec<(String, Direction)> {
    let page = owner
        .profile
        .history_page(&peer.account_id(), None, 100)
        .unwrap();
    page.messages()
        .iter()
        .map(|message| {
            (
                String::from_utf8(message.text().to_vec()).unwrap(),
                message.direction(),
            )
        })
        .collect()
}

/// Every history record name of the profile of `party`, whoever the conversation is with.
fn history_names(party: &Party) -> Vec<String> {
    party
        .profile
        .database
        .names_with_prefix("history.")
        .unwrap()
}

/// Alice sent a first message to Carol and Carol opened it: this open of Alice's profile fetched
/// Carol's list, so a message of Carol on its session names its sender.
async fn alice_wrote_to_carol() -> (Party, Party) {
    let alice = party("alice", 3).await;
    let mut carol = party("carol", 3).await;
    let first = send(&alice, &mut carol, b"first").await.unwrap();
    open(&carol, &first).unwrap();
    (alice, carol)
}

#[tokio::test]
async fn a_message_of_a_confirmed_sender_is_stored_once_as_received_under_its_account() {
    let (mut alice, carol) = alice_wrote_to_carol().await;
    let blob = send(&carol, &mut alice, b"from carol").await.unwrap();

    let received = open(&alice, &blob).unwrap();

    assert!(matches!(received, Received::Message(_, _, None)));
    assert_eq!(received.as_slice(), b"from carol");
    assert_eq!(
        conversation(&alice, &carol),
        [("from carol".to_owned(), Direction::Received)]
    );
    let page = alice
        .profile
        .history_page(&carol.account_id(), None, 10)
        .unwrap();
    assert!(
        page.messages()[0].time_ms() > 0,
        "the wall clock of the profile"
    );
    assert_eq!(
        history_names(&alice).len(),
        2,
        "one message row and its counter, nothing else"
    );
}

#[tokio::test]
async fn two_messages_of_a_sender_are_two_rows_in_the_order_they_were_opened() {
    let (mut alice, carol) = alice_wrote_to_carol().await;
    for text in [&b"one"[..], b"two"] {
        let blob = send(&carol, &mut alice, text).await.unwrap();
        open(&alice, &blob).unwrap();
    }

    assert_eq!(
        conversation(&alice, &carol),
        [
            ("two".to_owned(), Direction::Received),
            ("one".to_owned(), Direction::Received)
        ]
    );
}

#[tokio::test]
async fn a_message_with_no_confirmed_sender_is_stored_nowhere() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"hello bob").await.unwrap();

    let received = open(&bob, &first).unwrap();

    assert!(
        matches!(received, Received::Unconfirmed(_)),
        "no list was fetched in this open"
    );
    assert_eq!(received.as_slice(), b"hello bob");
    assert_eq!(history_names(&bob), Vec::<String>::new());
}

#[tokio::test]
async fn a_blob_that_does_not_open_stores_nothing() {
    let (alice, _carol) = alice_wrote_to_carol().await;

    assert!(open(&alice, b"not a message of this account").is_err());

    assert_eq!(history_names(&alice), Vec::<String>::new());
}

#[tokio::test]
async fn a_message_of_a_sibling_device_stores_no_row_and_names_no_history_error() {
    let mut siblings = siblings().await;
    let blob = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();

    let received = open(&siblings.two, &blob).unwrap();

    assert!(
        matches!(received, Received::Control),
        "a sibling sends a grant batch, never a text; any text of an own device reaches the \
         outcome with no history error and no row"
    );
    assert_eq!(history_names(&siblings.two), Vec::<String>::new());
    assert_eq!(history_names(&siblings.one), Vec::<String>::new());
}

#[tokio::test]
async fn a_failed_write_still_hands_out_the_text_with_the_error_and_the_next_message_takes_the_first_index()
 {
    let (mut alice, carol) = alice_wrote_to_carol().await;
    let lost = send(&carol, &mut alice, b"lost to the store")
        .await
        .unwrap();
    {
        let _fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
        let received = open(&alice, &lost).unwrap();

        assert_eq!(
            received.as_slice(),
            b"lost to the store",
            "the text is not lost"
        );
        assert!(matches!(
            received,
            Received::Message(_, _, Some(HistoryWriteError::Unavailable))
        ));
    }
    assert_eq!(
        history_names(&alice),
        Vec::<String>::new(),
        "nothing was stored"
    );

    let next = send(&carol, &mut alice, b"kept").await.unwrap();
    let received = open(&alice, &next).unwrap();

    assert!(matches!(received, Received::Message(_, _, None)));
    assert_eq!(
        conversation(&alice, &carol),
        [("kept".to_owned(), Direction::Received)]
    );
}

#[tokio::test]
async fn the_sender_of_a_message_handed_out_through_the_inbox_names_why_it_has_no_history_row() {
    let (mut alice, carol) = alice_wrote_to_carol().await;
    let handle = alice.profile.device_account().unwrap();
    let lost = send(&carol, &mut alice, b"lost").await.unwrap();
    let kept = send(&carol, &mut alice, b"kept").await.unwrap();

    let failed = {
        let _fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
        alice
            .profile
            .inbox(clock())
            .open_or_link(&handle, &lost)
            .await
            .unwrap()
    };
    let stored = alice
        .profile
        .inbox(clock())
        .open_or_link(&handle, &kept)
        .await
        .unwrap();

    let history_of = |outcome: &InboxOutcome| match outcome {
        InboxOutcome::Message(_, sender) => sender.history_error(),
        _ => panic!("a message was expected"),
    };
    assert_eq!(history_of(&failed), Some(HistoryWriteError::Unavailable));
    assert_eq!(history_of(&stored), None);
}

// The sent side: a `Messenger` over a real profile, at one node that serves Bob's records.

/// The directory of one node that every connection shares: what the test publishes into it is
/// what the next connection is served. A hand double over one `MemoryDirectory`: `Mesh` keeps no
/// publish.
pub(super) struct SharedDirectory(Arc<Mutex<MemoryDirectory>>);

impl SharedDirectory {
    /// A connection to the node whose directory is `directory`.
    pub(super) const fn of(directory: Arc<Mutex<MemoryDirectory>>) -> Self {
        Self(directory)
    }
}

impl DirectoryNode for SharedDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        b"the history node".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let answer = pollster_ready(self.0.lock().unwrap().request(request, via));
        std::future::ready(answer)
    }
}

/// Runs `future`, which a `MemoryDirectory` answer always is ready, to its output.
fn pollster_ready<T>(future: impl Future<Output = T>) -> T {
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the directory double waited"),
    }
}

/// One node reached by every connection of every class: the directory of the records the test
/// publishes into, and the mesh that takes the registrations and the intros.
pub(super) struct OneNode {
    pub(super) directory: Arc<Mutex<MemoryDirectory>>,
    pub(super) mesh: Mesh,
}

impl NodeConnector for OneNode {
    type Own = <Mesh as NodeConnector>::Own;
    type Outbound = <Mesh as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send {
        self.mesh.connect_own(address)
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.mesh.connect_outbound(address)
    }
}

impl DirectoryConnector for OneNode {
    type Node = SharedDirectory;

    fn connect_directory(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<SharedDirectory, TransportError>> + Send {
        std::future::ready(Ok(SharedDirectory(Arc::clone(&self.directory))))
    }
}

/// The node that serves what `bob` published so far, as the one node of a messenger.
pub(super) fn node_of(bob: &mut Party) -> OneNode {
    let node = std::mem::replace(
        &mut bob.served,
        DirectoryClient::new(MemoryDirectory::default()),
    )
    .into_node();
    OneNode {
        directory: Arc::new(Mutex::new(node)),
        mesh: Mesh::default(),
    }
}

#[tokio::test]
async fn a_send_stores_its_text_once_when_a_device_took_it_and_an_accept_or_an_empty_send_stores_none()
 {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let node = node_of(&mut bob);
    let directory = Arc::clone(&node.directory);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let address = format!(
        "/ip4/10.0.0.1/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(1)
    );
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(
            &network,
            &NodeRoles::choose(std::slice::from_ref(&address)).unwrap(),
        )
        .await
        .unwrap();
    let card = ContactCard::new_crypto(&bob.account_id(), &[address]).unwrap();

    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();

    assert_eq!(
        sent.devices(),
        &[(
            SdkDeviceId::from_crypto(bob.account.device_id()),
            Delivery::Intro
        )]
    );
    assert_eq!(sent.history_error(), None);
    assert_eq!(
        conversation(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)],
        "one row for the send, under the account the node proved"
    );

    let accepted = messenger.accept(&mut inbox, &card, &network).await.unwrap();
    assert!(
        accepted
            .devices()
            .iter()
            .all(|(_, delivery)| matches!(delivery, Delivery::Put | Delivery::Intro))
    );
    assert_eq!(accepted.history_error(), None);
    assert_eq!(
        conversation(&alice, &bob).len(),
        1,
        "a grant-only answer is no message of the conversation"
    );

    // The node now serves the list that revokes Bob's key: the next send reaches no device.
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    let mut publisher = DirectoryClient::new(SharedDirectory(directory));
    publisher
        .publish_record_proto(
            RecordKind::DeviceList,
            revoking,
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();
    let nothing = messenger
        .send(&mut inbox, &card, &network, b"to no device")
        .await
        .unwrap();

    assert!(nothing.devices().is_empty(), "{:?}", nothing.devices());
    assert_eq!(nothing.history_error(), None);
    assert_eq!(
        conversation(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)],
        "a send that placed nothing writes nothing"
    );
}
