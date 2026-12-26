// SPDX-License-Identifier: AGPL-3.0-only
//! What the profile writes to the local chat history when a real message is opened or sent: real
//! profiles (`SQLCipher` files, Argon2id), real libsignal sessions and signed records; the only
//! doubles are the directory connection and the mesh of the nodes.
//!
//! Received: the text of a message whose sender this open confirmed is stored once, under the
//! account of the confirmed sender; a message that fails a check, one with no confirmed sender, a
//! control message and a message of an own device store nothing. A write that fails still hands
//! the text out, with the error beside it. Sent: `Messenger::send` stores a text once, in the
//! transaction of the first copy that is queued, and a send that placed nothing or a grant-only
//! `accept` stores nothing.
//! "Once per opened blob" when an unread outcome is parked again is proved where the parking is:
//! `an_outcome_that_was_given_back_is_returned_again_once_and_confirmed_after_that` in
//! `messenger/receiver/tests/handout.rs` (the blob is opened once, and the write is part of the
//! open).

use std::{
    future::Future,
    sync::{Arc, Mutex},
};

use pigeon_core::{
    history::{
        charge::{ROW_OVERHEAD, Scope, pointer_charge},
        settings::{HistorySettings, HistoryValues},
    },
    outbox::MessageId,
    payload::BlobSource,
};
use pigeon_proto::{directory::DirectoryResponse, payload_envelope::MAX_TEXT_BYTES};
use pigeon_store::{
    error::{HistoryError, StoreError},
    history::{Direction, value_len},
    seen_messages::lookup_in,
};

use super::{
    own_support::{sibling_send, siblings},
    revoked_support::revoking_list,
    *,
};
use crate::{
    ContactCard, Messenger, NodeRoles,
    error::TransportError,
    hook_slot::{self, Armed, HookSlot},
    messenger::Delivery,
    port::{DirectoryConnector, DirectoryNode, NodeConnector, ViaClient},
    profile::{
        CopyRoute, HistoryWriteError, QueueCopy, SentRow,
        devices::grants::{
            gate::GrantSource,
            send::{PeerDevice, SendContent},
        },
        history::fault_hook,
    },
    test_support::mesh::Mesh,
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

    assert!(matches!(*received, Received::Message(_, _, None)));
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
        3,
        "one message row, its counter and the total, nothing else"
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
    let first = send(&alice, &mut bob, b"may I?").await.unwrap();
    open(&bob, &first).unwrap();
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let names = history_names(&bob);
    let second = send(&alice, &mut bob, b"hello bob").await.unwrap();

    let received = open(&bob, &second).unwrap();

    assert!(
        matches!(*received, Received::Unconfirmed(_)),
        "no list was fetched in this open"
    );
    assert_eq!(received.as_slice(), b"hello bob");
    assert_eq!(history_names(&bob), names);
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
        matches!(*received, Received::Control),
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
            *received,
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

    assert!(matches!(*received, Received::Message(_, _, None)));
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

thread_local! {
    /// What runs before the node answers a directory request, given that request: another handle
    /// that writes while the answer is awaited. Empty unless a test sets it.
    static BEFORE_ANSWER: HookSlot<BeforeAnswer> = const { hook_slot::empty() };
}

type BeforeAnswer = Box<dyn FnMut(&DirectoryRequest)>;

/// Sets the hook of the directory requests of this test until the returned guard is dropped.
pub(super) fn set_before_answer(
    hook: impl FnMut(&DirectoryRequest) + 'static,
) -> Armed<BeforeAnswer> {
    hook_slot::arm(&BEFORE_ANSWER, Box::new(hook))
}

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
        hook_slot::run(&BEFORE_ANSWER, |hook| hook(&request));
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

impl DirectoryConnector for OneNode {
    type Node = SharedDirectory;

    fn connect_directory(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<SharedDirectory, TransportError>> + Send {
        // The mesh says whether the node at `address` answers.
        let reached = pollster_ready(self.mesh.connect_directory(entry, address));
        std::future::ready(reached.map(|_| SharedDirectory(Arc::clone(&self.directory))))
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
    assert_eq!(
        conversation(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)],
        "one row for the send, under the account the node proved"
    );

    let accepted = messenger
        .accept(&mut inbox, &card, &network)
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    assert!(
        accepted
            .devices()
            .iter()
            .all(|(_, delivery)| matches!(delivery, Delivery::Put | Delivery::Intro))
    );
    assert_eq!(
        conversation(&alice, &bob).len(),
        1,
        "a grant-only answer is no message of the conversation"
    );

    // The node now serves the list that revokes Bob's key: the next send is refused.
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
        .await;

    assert!(
        matches!(nothing, Err(crate::error::SdkError::NoActiveDevice)),
        "{nothing:?}"
    );
    assert_eq!(
        conversation(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)],
        "a send that placed nothing writes nothing"
    );
}

// The bounds of the history: a send is refused before any node is asked, a refusal in the
// transaction of the first copy rolls the whole send back, a received text at a bound is handed
// out and not stored.

/// The bounds of these tests: 4 MiB for the profile and 1 MiB for one conversation.
fn small_bounds() -> HistorySettings {
    HistorySettings::new(HistoryValues {
        profile_bytes: 4 * 1024 * 1024,
        conversation_bytes: 1024 * 1024,
    })
    .unwrap()
}

/// Sets the small bounds on `owner` and fills its conversation with `peer` to the byte: the longest
/// texts that fit (62 134 bytes charged each, the pointer of the row included; 16 in an empty
/// conversation) and one text that takes what is left.
pub(super) fn fill_to_the_conversation_bound(owner: &Party, peer: &Party) {
    owner.profile.set_history_bounds_for_test(small_bounds());
    let longest = "x".repeat(MAX_TEXT_BYTES);
    let left = || {
        let usage = owner.profile.history_usage(&peer.account_id()).unwrap();
        usage.conversation_bound() - usage.conversation_charged()
    };
    let charge = |text_len| ROW_OVERHEAD + pointer_charge(1) + value_len(text_len);
    while left() > charge(MAX_TEXT_BYTES) {
        assert_eq!(
            owner
                .profile
                .record_sent_text(&peer.account_id(), longest.as_bytes()),
            None
        );
    }
    let rest = "x".repeat(usize::try_from(left() - charge(0)).unwrap());
    assert_eq!(
        owner
            .profile
            .record_sent_text(&peer.account_id(), rest.as_bytes()),
        None
    );
    let usage = owner.profile.history_usage(&peer.account_id()).unwrap();
    assert_eq!(usage.conversation_charged(), usage.conversation_bound());
}

/// Every record name of the profile of `party`.
fn all_names(party: &Party) -> Vec<String> {
    party.profile.database.names_with_prefix("").unwrap()
}

#[tokio::test]
async fn a_send_that_would_pass_a_bound_is_refused_before_any_node_is_asked_or_anything_is_sealed()
{
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let node = node_of(&mut bob);
    let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &super::outbox_paths::roles())
        .await
        .unwrap();
    fill_to_the_conversation_bound(&alice, &bob);
    let names_before = all_names(&alice);
    let requests_before = directory.lock().unwrap().requests.len();
    let (asks_before, connections_before) = (mesh.asks().len(), mesh.node_connections());

    let refused = messenger
        .send(
            &mut inbox,
            &super::outbox_resend::card_at(&bob, 1),
            &network,
            b"one more",
        )
        .await;

    assert_eq!(
        refused.unwrap_err(),
        crate::error::SdkError::HistoryWrite(HistoryWriteError::ConversationFull)
    );
    assert_eq!(directory.lock().unwrap().requests.len(), requests_before);
    assert_eq!(
        (mesh.asks().len(), mesh.node_connections()),
        (asks_before, connections_before),
        "no node was asked"
    );
    assert_eq!(
        all_names(&alice),
        names_before,
        "nothing was sealed or stored"
    );
    assert_eq!(
        conversation(&alice, &bob).len(),
        17,
        "nothing was deleted to make room"
    );
}

#[tokio::test]
async fn a_refusal_at_a_bound_in_the_transaction_of_the_first_copy_rolls_the_whole_send_back() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    // Bob's list names a second active device: its seal must never be asked for.
    let mut devices = super::confirmation::alices_devices(&bob);
    devices
        .add(
            pigeon_crypto::device::DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    let list = super::confirmation::alices_list(&bob, FIRST_VERSION + 1, &devices);
    super::confirmation::serve_list(&mut bob, list).await;
    let node = node_of(&mut bob);
    let (mesh, directory) = (node.mesh.clone(), Arc::clone(&node.directory));
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &super::outbox_paths::roles())
        .await
        .unwrap();
    let row_before = alice.row_for(&bob);
    // The pre-check passes: the history is empty, the row is refused where it is written.
    let _full = fault_hook::set(|| {
        Err(StoreError::History(HistoryError::HistoryFull(
            Scope::Profile,
        )))
    });

    let refused = messenger
        .send(
            &mut inbox,
            &super::outbox_resend::card_at(&bob, 1),
            &network,
            b"to bob",
        )
        .await;

    assert_eq!(
        refused.unwrap_err(),
        crate::error::SdkError::HistoryWrite(HistoryWriteError::ProfileFull)
    );
    let names = all_names(&alice);
    assert!(
        names
            .iter()
            .all(|name| !name.starts_with("outbox.") && !name.starts_with("history.")),
        "no copy and no history row: {names:?}"
    );
    assert_eq!(alice.row_for(&bob), row_before, "no ratchet step");
    assert_eq!(mesh.intro_attempts() + mesh.all_put_attempts(), 0);
    let bundle_fetches = directory
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
        .count();
    assert_eq!(bundle_fetches, 1, "no request for the second device");
}

/// `from` seals `text` for the device of `to` as one more copy of the send whose history row is
/// `row`.
async fn seal_copy_of(
    from: &Party,
    to: &mut Party,
    row: &Arc<SentRow>,
    text: &[u8],
) -> Result<(), SdkError> {
    let queue = QueueCopy::of_text(
        CopyRoute::Mailbox {
            network: b"public".to_vec(),
        },
        Arc::clone(row),
    );
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_for_device(
            &handle,
            &mut to.served,
            &peer,
            SdkDeviceId::from_crypto(device_id),
            text,
            crate::test_network::SENT_MS,
            &from.profile.use_for_tests(b"public"),
            SdkSizeClass::MailboxPut,
            clock(),
            Some(&queue),
        )
        .await
        .map(drop)
}

#[tokio::test]
async fn a_second_new_copy_for_the_same_device_of_a_send_is_refused_and_charges_nothing() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let row = alice.profile.sent_row_now();

    seal_copy_of(&alice, &mut bob, &row, b"to bob")
        .await
        .unwrap();
    let after_the_first = alice.profile.history_usage(&bob.account_id()).unwrap();
    let second = seal_copy_of(&alice, &mut bob, &row, b"to bob").await;

    assert_eq!(
        second,
        Err(SdkError::HistoryWrite(HistoryWriteError::Damaged)),
        "the pointer of the row lists the device already"
    );
    assert_eq!(
        alice.profile.history_usage(&bob.account_id()).unwrap(),
        after_the_first
    );
    assert_eq!(
        after_the_first.conversation_charged(),
        2_140,
        "one row: 6 text bytes, 26 header bytes, 1 024 overhead and the pointer of a send to one device"
    );
    assert_eq!(conversation(&alice, &bob).len(), 1, "one row for the send");
}

/// `owner` holds a grant of `sender`'s mailbox in `public`.
fn holds_grant_of(owner: &Party, sender: &Party) {
    let device = sender.remote();
    let networks = [public()];
    owner.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&device),
            sender: &device,
            sender_networks: &networks,
        },
        &super::grants::received_grant(b"public"),
    );
}

/// `from` seals `text` as the copy `id` for the device of `to`.
async fn send_id(from: &Party, to: &mut Party, text: &[u8], id: MessageId) -> Vec<u8> {
    from.holds_the_contact(to);
    let (peer, device_id) = (to.account_id(), to.account.device_id());
    let handle = from.profile.device_account().unwrap();
    from.profile
        .seal_content_for_device(
            &handle,
            &mut to.served,
            PeerDevice {
                peer: &peer,
                device_id,
            },
            &SendContent::text(
                text,
                id,
                crate::test_network::SENT_MS,
                &from.profile.use_for_tests(b"public"),
                SizeClass::MailboxPut,
            ),
            clock(),
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_text_received_at_a_bound_is_handed_out_once_not_stored_not_acknowledged_and_its_id_is_not_recorded()
 {
    let (mut alice, carol) = alice_wrote_to_carol().await;
    super::grants::with_mailbox(&alice, b"public");
    alice
        .profile
        .add_correspondent_crypto(&carol.account_id())
        .unwrap();
    holds_grant_of(&alice, &carol);
    fill_to_the_conversation_bound(&alice, &carol);
    let rows_before = conversation(&alice, &carol).len();
    let id = MessageId::from_bytes([7; 16]);
    let blob = send_id(&carol, &mut alice, b"from carol", id).await;
    let seen = |owner: &Party| {
        owner
            .profile
            .database
            .names_with_prefix("seen-message.")
            .unwrap()
    };
    assert_eq!(seen(&alice), Vec::<String>::new());
    let mut inbox = alice.profile.inbox(clock());

    let (received, replies) = inbox
        .read_handing(&alice.account, &blob, BlobSource::Mailbox)
        .unwrap();

    assert_eq!(received.as_slice(), b"from carol");
    assert!(matches!(
        *received,
        Received::Message(_, _, Some(HistoryWriteError::ConversationFull))
    ));
    assert_eq!(conversation(&alice, &carol).len(), rows_before, "no row");
    assert_eq!(
        seen(&alice),
        Vec::<String>::new(),
        "no id is recorded as seen"
    );
    assert!(
        replies.ack.is_none(),
        "a text that was not stored owes no acknowledgement"
    );
    let account = carol.account_id();
    let owed = alice
        .profile
        .database
        .transaction::<_, StoreError>(|transaction| lookup_in(transaction, &account, &id))
        .unwrap();
    assert_eq!(owed, None);
    assert!(alice.profile.owed_acks(None).is_empty());
}

#[tokio::test]
async fn a_full_history_does_not_stop_an_accept() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let node = node_of(&mut bob);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger
        .publish_inbox(&network, &super::outbox_paths::roles())
        .await
        .unwrap();
    fill_to_the_conversation_bound(&alice, &bob);
    let rows_before = conversation(&alice, &bob).len();

    let accepted = messenger
        .accept(
            &mut inbox,
            &super::outbox_resend::card_at(&bob, 1),
            &network,
        )
        .await
        .unwrap()
        .into_reply()
        .unwrap();

    assert!(
        accepted
            .devices()
            .iter()
            .all(|(_, delivery)| matches!(delivery, Delivery::Put | Delivery::Intro)),
        "{:?}",
        accepted.devices()
    );
    assert_eq!(conversation(&alice, &bob).len(), rows_before);
}
