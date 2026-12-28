// SPDX-License-Identifier: AGPL-3.0-only
//! The work after an open on a line on which no answer comes in one window of the application (ADR
//! 0021 section 2.6.2, "The work after an open"). Real profiles and sessions, the production inbox,
//! and the class N connections behind a slow line: what is asked is asked once, a message has its
//! sender, and nothing waits longer than its limit.

use std::collections::HashMap;

use pigeon_core::send::list_hold::ListStep;
use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{clock::ManualClock, timer::TokioTimer};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};

use super::{
    super::slow_line::{Line, Sent as SentOnQueue, SlowDirectory, SlowQueue, SlowReceiver, Time},
    still_to_tell::nobody_told,
    *,
};
use crate::{
    linking::InboxOutcome,
    port::{DirectoryNode, ViaClient},
    profile::AckDue,
};

/// The time of one answer, more than one window.
const SLOW: Duration = Duration::from_secs(3);
const SECOND: Duration = Duration::from_secs(1);
/// Windows enough for a list, an answer and what follows them.
const ENOUGH: usize = 15;

/// The records of each account: whether it is the device list, the account, and the bytes.
type Records = HashMap<(bool, [u8; 32]), Vec<u8>>;

/// A node that serves the newest records it was given of each account.
#[derive(Clone, Default)]
struct Book(Arc<Mutex<Records>>);

impl Book {
    fn serve(&self, of: &Peer) {
        self.serve_list(of, of.device_list.clone());
        let key = (false, *of.id().as_bytes());
        self.0.lock().unwrap().insert(key, of.identity_doc.clone());
    }

    fn serve_list(&self, of: &Peer, list: Vec<u8>) {
        let key = (true, *of.id().as_bytes());
        self.0.lock().unwrap().insert(key, list);
    }
}

impl DirectoryNode for Book {
    fn node_peer_id(&self) -> Vec<u8> {
        b"the intro node".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let record = match request {
            DirectoryRequest::FetchRecord { kind, account_id } => {
                let key = (kind == RecordKind::DeviceList, account_id);
                self.0.lock().unwrap().get(&key).cloned()
            }
            _ => None,
        };
        ready(Ok(record.map_or_else(
            || DirectoryResponse::error(ErrorCode::NotFound),
            |record| DirectoryResponse::FetchRecord { record },
        )))
    }
}

/// Bob after an unlock: no list was fetched in this open. His contacts hold a grant of him and he
/// holds one of each of them, so a text of theirs is acknowledged.
struct Unlocked {
    bob: Peer,
    friends: Vec<Peer>,
    time: Time,
    node: Node,
    book: Book,
    lists: Line<DirectoryRequest>,
    queue: Line<SentOnQueue>,
}

/// Whether Bob holds the grants of his contacts at the start.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Grants {
    Held,
    /// The next message of a contact brings the first one.
    OnTheirWay,
}

impl Unlocked {
    async fn with(friends: &[&str]) -> Self {
        Self::with_grants(friends, Grants::Held).await
    }

    async fn with_grants(friends: &[&str], grants: Grants) -> Self {
        let time = Time::from(ManualClock::at(clock().now()));
        let mut bob = peer_in("bob", 1, &time.environment()).await;
        bob.profile
            .create(&SdkNetworkId::from_proto(public()), &SystemClock)
            .unwrap();
        crate::profile::test_mailboxes::register_at_the_test_node(&bob.profile, &public());
        bob.profile
            .keep_created_records(
                &bob.id(),
                &bob.identity_doc,
                &bob.device_list,
                &AccountCreation::for_tests(),
            )
            .unwrap();
        let (book, node) = (Book::default(), Node::timed());
        let mut held = Vec::new();
        for word in friends {
            held.push(befriended(&mut bob, word, (&book, &node), grants).await);
        }
        let bob = bob.reopened_in(&time.environment());
        // The open of a receiver notes the node that it reads from, for the grants it gives.
        crate::profile::test_mailboxes::register_at_the_test_node(&bob.profile, &public());
        Self {
            bob,
            friends: held,
            time,
            node,
            book,
            lists: Line::answering_after(SLOW),
            queue: Line::answering_after(SLOW),
        }
    }

    /// `text` of the friend `from` waits in the own mailbox of Bob.
    async fn text(&mut self, from: usize, text: &[u8]) {
        let blob = self.sealed(from, text).await;
        self.node.put(BlobSource::Mailbox, blob);
    }

    /// The blob of `text` of the friend `from` for the own mailbox of Bob.
    async fn sealed(&mut self, from: usize, text: &[u8]) -> Vec<u8> {
        let bob = (self.bob.id(), self.bob.account.device_id());
        let friend = &self.friends[from];
        alice_seals(friend, &mut self.bob.served, bob, text).await
    }

    /// The same in his intro queue, which asks for an answer.
    async fn first_text(&mut self, from: usize, text: &[u8]) {
        let friend = &self.friends[from];
        let blob = friend.first_message_to(&mut self.bob, text).await;
        self.node.put(BlobSource::IntroQueue, blob);
    }

    /// Bob's receiver with the inbox of the product.
    fn receiver(&self) -> SlowReceiver<'_> {
        let mailbox = self
            .bob
            .profile
            .load(&SdkNetworkId::from_proto(public()))
            .unwrap()
            .unwrap();
        let slow = SlowDirectory::new(self.book.clone(), self.lists.clone());
        let nodes = (
            OwnConnection(self.node.clone()),
            SlowQueue::new(NamedConnection(self.node.clone()), self.queue.clone()),
        );
        Receiver::over_for_tests(
            &self.bob.profile,
            Arc::new(self.bob.profile.device_account().unwrap()),
            nodes,
            mailbox,
            Some(Box::new(DirectoryClient::new(slow).for_receiver())),
        )
        .with_clock(Arc::new(self.time.wall.clone()))
    }

    fn holds_the_grant_of(&self, friend: usize) -> bool {
        let friend = self.friends[friend].remote();
        let held = self.bob.profile.held_grant(&friend, &public());
        held.unwrap().is_some()
    }

    /// How many texts the history with the friend `of` holds.
    fn history(&self, of: usize) -> usize {
        let page = self
            .bob
            .profile
            .history_page(&self.friends[of].id(), None, 100);
        page.unwrap().messages().len()
    }

    /// How often a list was asked for.
    fn lists_asked(&self) -> usize {
        self.lists
            .sent_of(|request| matches!(request, DirectoryRequest::FetchRecord { .. }))
    }

    /// How many copies are queued for the friend `of`: its acknowledgements.
    fn queued_for(&self, of: usize) -> usize {
        let left = self.bob.profile.outbox_left_rows(&self.friends[of].id());
        let rows = left.unwrap().to_send;
        rows.iter().map(|row| row.copies).sum()
    }

    /// The stored fan-out record of the friend `of`.
    fn record_of(&self, of: usize) -> Option<Vec<u8>> {
        let account = self.friends[of].id();
        self.bob.profile.stored_fanout(account.as_bytes()).unwrap()
    }

    /// Reads until an answer was sent, [`ENOUGH`] windows at most.
    async fn reads_until_the_answer_is_out(&self, receiver: &mut SlowReceiver<'_>) {
        for _ in 0..ENOUGH {
            if self.queue.sent() > 0 {
                return;
            }
            assert!(self.time.read(receiver, 1).await.is_none());
        }
        panic!("no answer was sent in {ENOUGH} windows");
    }

    fn blobs_delivered(&self) -> usize {
        self.queue
            .sent_of(|sent| matches!(sent, SentOnQueue::Blob(_)))
    }
}

/// A new contact `word` of `bob`: both accepted each other and it wrote to him.
async fn befriended(
    bob: &mut Peer,
    word: &str,
    (book, node): (&Book, &Node),
    grants: Grants,
) -> Peer {
    let friend = peer(word, 1).await;
    book.serve(&friend);
    let contact = bob
        .profile
        .accept_contact_crypto(&friend.id(), &friend.identity_doc, &friend.device_list)
        .unwrap();
    bob.profile.add_correspondent_crypto(&friend.id()).unwrap();
    bob.profile.note_lists_fetched_for_a_test(&contact);
    friend
        .profile
        .create(&SdkNetworkId::from_proto(public()), &SystemClock)
        .unwrap();
    crate::profile::test_mailboxes::register_at_the_test_node(&friend.profile, &public());
    let first = friend.first_message_to(bob, b"first").await;
    node.put(BlobSource::Mailbox, first);
    friend.profile.add_correspondent_crypto(&bob.id()).unwrap();
    if grants == Grants::Held {
        let to = (bob.id(), bob.account.device_id());
        let second = alice_seals(&friend, &mut bob.served, to, b"with a grant").await;
        node.put(BlobSource::Mailbox, second);
    }
    let mut receiver = bobs_receiver(
        &bob.profile,
        &Arc::default(),
        node,
        Box::new(DirectoryClient::new(book.clone())),
    );
    for _ in 0..node.held(BlobSource::Mailbox).len() {
        assert!(receiver.poll().await.unwrap().is_some());
        receiver.confirm_delivered().await.unwrap();
    }
    assert_eq!(node.held(BlobSource::Mailbox), [[]; 0]);
    friend
}

/// The text and the account of a message with a sender.
fn named(outcome: Option<InboxOutcome>) -> (Vec<u8>, AccountId) {
    match outcome {
        Some(InboxOutcome::Message(text, sender)) => {
            (text.to_vec(), sender.account_id().to_crypto())
        }
        Some(InboxOutcome::UnconfirmedMessage(_)) => panic!("the text has no sender"),
        Some(_) => panic!("another outcome than a text"),
        None => panic!("no text came"),
    }
}

fn unnamed(outcome: Option<InboxOutcome>) -> Vec<u8> {
    match outcome {
        Some(InboxOutcome::UnconfirmedMessage(text)) => text.to_vec(),
        Some(_) => panic!("another outcome than a text with no sender"),
        None => panic!("no text came"),
    }
}

// The list of the sender

#[tokio::test(start_paused = true)]
async fn a_text_has_its_sender_when_the_list_takes_longer_than_a_window() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.text(0, b"after the unlock").await;
    let queued = scene.queued_for(0);
    let mut receiver = scene.receiver();

    let came = scene.time.read(&mut receiver, ENOUGH).await;

    let alice = scene.friends[0].id();
    assert_eq!(named(came), (b"after the unlock".to_vec(), alice));
    assert_eq!(scene.lists_asked(), 1, "the list is asked for once");
    assert_eq!(scene.history(0), 3, "one row for the text");
    receiver.confirm_delivered().await.unwrap();
    assert_eq!(scene.node.held(BlobSource::Mailbox), [[]; 0]);
    assert!(scene.time.read(&mut receiver, 3).await.is_none(), "once");
    assert_eq!(scene.queued_for(0), queued + 1, "it is acknowledged");
}

#[tokio::test(start_paused = true)]
async fn the_texts_of_two_contacts_have_their_senders_with_one_list_at_a_time() {
    let mut scene = Unlocked::with(&["alice", "carol"]).await;
    scene.text(0, b"from alice").await;
    scene.text(1, b"from carol").await;
    let mut receiver = scene.receiver();

    let mut came = Vec::new();
    for _ in 0..2 {
        came.push(named(scene.time.read(&mut receiver, ENOUGH).await));
    }

    let [alice, carol] = [0, 1].map(|friend| scene.friends[friend].id());
    let expected = [
        (b"from alice".to_vec(), alice),
        (b"from carol".to_vec(), carol),
    ];
    assert_eq!(came, expected);
    assert_eq!(scene.lists_asked(), 2, "one list for each");
}

/// Only the work before the list holds a text back, never the work after it.
#[tokio::test(start_paused = true)]
async fn the_wait_for_a_list_ends_with_it_though_the_next_work_has_no_answer() {
    const FAST: Duration = Duration::from_millis(500);
    let scene = Unlocked::with(&["alice"]).await;
    scene.lists.set(Some(FAST));
    let mut receiver = scene.receiver();
    receiver.after_open.wanted = Some(scene.friends[0].id());
    receiver.after_open.own_list_wanted = true;

    let began = scene.time.wall.now();
    let next_is_silent = async {
        TokioTimer.sleep(FAST / 5).await;
        scene.lists.set(None);
    };
    let waits = async { tokio::join!(receiver.wait_for_work(true), next_is_silent) };
    scene.time.during(waits).await;

    let waited = scene.time.wall.now().duration_since(began).unwrap();
    assert!(waited < SECOND, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn a_text_whose_list_waits_for_another_work_causes_no_read_at_the_floor() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.text(0, b"later").await;
    scene.lists.set(None);
    let mut receiver = scene.receiver();
    receiver.after_open.own_list_wanted = true;
    receiver.desk().look();
    let before = scene.node.reads_of(BlobSource::Mailbox).len();

    let receive = receiver.receive(10 * SECOND, 9 * SECOND);
    assert!(scene.time.during(receive).await.is_err());

    let reads = scene.node.reads_of(BlobSource::Mailbox).len() - before;
    assert!(reads <= 2, "one at the start and one poll: {reads}");
}

#[tokio::test(start_paused = true)]
async fn a_fetch_that_was_only_cut_is_never_a_failed_one() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.text(0, b"at last").await;

    // Eleven minutes in which each start of the application is too short for the list.
    for _ in 0..22 {
        let mut receiver = scene.receiver();
        assert!(scene.time.read(&mut receiver, 1).await.is_none());
        drop(receiver);
        scene.time.passes(Duration::from_secs(27)).await;
    }

    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"at last");
}

#[tokio::test(start_paused = true)]
async fn a_list_that_no_node_serves_holds_a_text_for_ten_minutes_and_one_request() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.lists.set(None);
    scene.text(0, b"no list").await;
    let later = scene.sealed(0, b"the next one").await;
    let mut receiver = scene.receiver();

    assert!(scene.time.read(&mut receiver, 200).await.is_none(), "600 s");
    // The request that is out is waited for: 30 s, and the windows around them.
    let came = scene.time.read(&mut receiver, 14).await;

    assert_eq!(unnamed(came), b"no list");
    let sent = scene.lists_asked();
    assert!((10..=14).contains(&sent), "one in 45 to 60 s: {sent}");
    assert_eq!(scene.history(0), 2, "it is in no history");

    scene.node.put(BlobSource::Mailbox, later);
    let came = scene.time.read(&mut receiver, 14).await;
    assert_eq!(unnamed(came), b"the next one", "it is not held again");
}

#[tokio::test(start_paused = true)]
async fn the_list_of_a_contact_that_was_deleted_meanwhile_names_nobody() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.text(0, b"from a deleted contact").await;
    let mut receiver = scene.receiver();
    assert!(scene.time.read(&mut receiver, 1).await.is_none());
    assert_eq!(scene.lists_asked(), 1, "the list is out");

    let alice = scene.friends[0].id();
    scene.bob.profile.delete_contact(&alice).unwrap();
    let came = scene.time.read(&mut receiver, ENOUGH).await;

    let is_named = matches!(came, Some(InboxOutcome::Message(..)));
    assert!(!is_named, "the answer was for the contact that is gone");
    assert_eq!(scene.lists_asked(), 1, "and nothing is asked about it");
}

#[tokio::test(start_paused = true)]
async fn the_list_asked_for_before_a_contact_was_deleted_says_nothing_after_it_was_added_again() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.text(0, b"before").await;
    let mut receiver = scene.receiver();
    assert!(scene.time.read(&mut receiver, 1).await.is_none());
    assert_eq!(scene.lists_asked(), 1, "the list is out");

    let (alice, bob) = (&scene.friends[0], &scene.bob.profile);
    bob.delete_contact(&alice.id()).unwrap();
    bob.accept_contact_crypto(&alice.id(), &alice.identity_doc, &alice.device_list)
        .unwrap();
    bob.add_correspondent_crypto(&alice.id()).unwrap();
    scene.node.drop_oldest(BlobSource::Mailbox);
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());

    let step = bob.contact_list_step(&alice.id()).unwrap();
    assert_eq!(step, ListStep::Fetch, "a list of now is asked for");
}

/// The grant of a contact asks for its list, and the contact is deleted before the answer.
#[tokio::test(start_paused = true)]
async fn the_list_that_a_grant_of_a_deleted_contact_asked_for_is_taken_by_no_later_work() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.text(0, b"with a grant").await;
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"with a grant");
    for _ in 0..ENOUGH {
        if scene.lists_asked() < 2 {
            // The list for the grant.
            assert!(scene.time.read(&mut receiver, 1).await.is_none());
        }
    }
    assert_eq!(scene.lists_asked(), 2, "the list for the grant is out");

    let (alice, bob) = (&scene.friends[0], &scene.bob.profile);
    bob.delete_contact(&alice.id()).unwrap();
    scene.book.serve_list(alice, revoking_list(alice));
    scene.time.passes(SLOW).await;
    receiver.desk().look();
    assert!(
        !receiver.after_open.is_busy(),
        "the grant went with its contact"
    );
    scene.time.passes(61 * SECOND).await;
    bob.accept_contact_crypto(&alice.id(), &alice.identity_doc, &alice.device_list)
        .unwrap();
    bob.add_correspondent_crypto(&alice.id()).unwrap();
    receiver.after_open.wanted = Some(alice.id());
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());

    assert_eq!(
        scene.lists_asked(),
        3,
        "the list of now, which revokes a device"
    );
}

/// A send settles what is owed with no work of the receiver around it, and may be dropped.
#[tokio::test(start_paused = true)]
async fn a_list_that_a_dropped_settle_asked_for_is_taken_by_nobody() {
    let mut scene = Unlocked::with(&["alice"]).await;
    let text = scene.sealed(0, b"of a revoked device").await;
    let mut first = scene.receiver();
    begins_an_acknowledgement(&scene, &mut first).await;
    drop(first);
    let mut receiver = scene.receiver();
    let alice = scene.friends[0].id();
    let cut = async |receiver: &mut SlowReceiver<'_>| {
        let settle = receiver.settle_owed_acks(Some(&alice));
        assert!(timeout(&TokioTimer, SECOND, settle).await.is_err());
        scene.time.passes(61 * SECOND).await;
    };

    cut(&mut receiver).await;
    assert_eq!(scene.lists_asked(), 2);
    scene
        .book
        .serve_list(&scene.friends[0], revoking_list(&scene.friends[0]));
    cut(&mut receiver).await;
    assert_eq!(scene.lists_asked(), 3, "the next settle asks anew");
    scene.node.put(BlobSource::Mailbox, text);
    let came = scene.time.read(&mut receiver, ENOUGH).await;

    assert!(came.is_none(), "it is no device of alice any more");
    assert_eq!(scene.lists_asked(), 4, "and so does the text");
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_nobody_took_for_a_minute_is_asked_for_again() {
    for (away, requests) in [(Duration::from_secs(40), 1), (Duration::from_secs(61), 2)] {
        let mut scene = Unlocked::with(&["alice"]).await;
        scene.text(0, b"of a revoked device").await;
        let mut receiver = scene.receiver();
        assert!(scene.time.read(&mut receiver, 1).await.is_none());

        let alice = &scene.friends[0];
        scene.book.serve_list(alice, revoking_list(alice));
        scene.time.passes(away).await;
        let came = scene.time.read(&mut receiver, ENOUGH).await;

        assert_eq!(scene.lists_asked(), requests, "after {away:?}");
        assert_eq!(came.is_some(), requests == 1, "after {away:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_is_asked_for_anew_when_nobody_looked_for_a_minute() {
    let [minute, three, moment] = [60_000, 180_000, 1].map(Duration::from_millis);
    for (away, requests) in [(minute, 1), (minute + moment, 2), (three, 2)] {
        for own_list in [false, true] {
            let scene = Unlocked::with(&["alice"]).await;
            let mut receiver = scene.receiver();
            if own_list {
                receiver.after_open.own_list_wanted = true;
            } else {
                receiver.after_open.wanted = Some(scene.friends[0].id());
            }
            receiver.desk().look();
            assert_eq!(scene.lists_asked(), 1);

            scene.time.passes_at_once(away).await;
            receiver.desk().look();

            let what = format!("after {away:?}, the own list: {own_list}");
            assert_eq!(scene.lists_asked(), requests, "{what}");
            assert_eq!(receiver.after_open.is_busy(), requests == 2, "{what}");
        }
    }
}

// What an opened message sets off

#[tokio::test(start_paused = true)]
async fn an_answer_that_takes_several_windows_is_sealed_once_and_delivered_once() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    let mut receiver = scene.receiver();

    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");
    assert_eq!(scene.blobs_delivered(), 0, "the text does not wait for it");
    receiver.confirm_delivered().await.unwrap();
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());

    assert_eq!(scene.queue.sent(), 2, "one ticket and one blob");
    assert_eq!(scene.blobs_delivered(), 1);
    let queue = scene.node.held(BlobSource::IntroQueue);
    assert!(queue.is_empty(), "the confirm waited for the delivery");
}

#[tokio::test(start_paused = true)]
async fn nothing_is_confirmed_beside_an_answer_that_is_on_its_way() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    scene.queue.set(Some(3 * SLOW));
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");
    scene.reads_until_the_answer_is_out(&mut receiver).await;

    // The receiver is done with this one as soon as it has read it.
    let garbage = b"garbage".to_vec();
    scene.node.put(BlobSource::IntroQueue, garbage.clone());
    let confirms = scene.node.confirms_asked(BlobSource::IntroQueue);
    assert!(scene.time.read(&mut receiver, 1).await.is_none());
    assert_eq!(scene.blobs_delivered(), 0, "the ticket is still out");
    assert_eq!(scene.node.confirms_asked(BlobSource::IntroQueue), confirms);
    assert_eq!(scene.node.held(BlobSource::IntroQueue), [garbage]);

    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(scene.queue.sent(), 2, "one ticket and one blob");
    assert_eq!(scene.node.held(BlobSource::IntroQueue), [[]; 0]);
}

#[tokio::test(start_paused = true)]
async fn the_queue_is_listened_to_again_after_a_delivery_while_other_work_goes_on() {
    const ARRIVES: Duration = Duration::from_secs(9);
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene
        .node
        .script_subscribes(BlobSource::IntroQueue, &[Ok(())]);
    scene.first_text(0, b"one").await;
    let two = scene.friends[0]
        .first_message_to(&mut scene.bob, b"two")
        .await;
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"one");
    scene.reads_until_the_answer_is_out(&mut receiver).await;
    // The work after the delivery gets no answer.
    scene.lists.set(None);
    receiver.after_open.own_list_wanted = true;

    let began = scene.time.wall.now();
    let arrives = async {
        TokioTimer.sleep(ARRIVES).await;
        scene.node.put(BlobSource::IntroQueue, two);
        scene.node.notice(BlobSource::IntroQueue);
    };
    // A poll comes after 40 seconds only.
    let receive = receiver.receive(60 * SECOND, 40 * SECOND);
    let (came, ()) = scene
        .time
        .during(async { tokio::join!(receive, arrives) })
        .await;

    assert_eq!(named(came.ok()).0, b"two");
    let waited = scene.time.wall.now().duration_since(began).unwrap();
    assert!(waited <= ARRIVES + 3 * SECOND, "the notice: {waited:?}");
}

#[tokio::test(start_paused = true)]
async fn an_answer_is_delivered_in_the_wait_in_which_it_was_sealed() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");
    assert_eq!(scene.queue.sent(), 0, "the list of the grant is out");

    // The next poll comes at the end of this one.
    let receive = receiver.receive(20 * SECOND, 19 * SECOND);
    assert!(scene.time.during(receive).await.is_err());

    assert_eq!(scene.blobs_delivered(), 1);
}

#[tokio::test(start_paused = true)]
async fn no_answer_is_delivered_beside_a_confirm_that_is_out() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");

    scene.node.hold_confirms(BlobSource::IntroQueue, true);
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(scene.queue.sent(), 0, "its place is taken");
    assert_eq!(
        scene.record_of(0),
        None,
        "an answer that waits did not fail"
    );
    assert_eq!(
        scene.node.confirms_asked(BlobSource::IntroQueue),
        1,
        "one goes on"
    );

    scene.node.hold_confirms(BlobSource::IntroQueue, false);
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(scene.blobs_delivered(), 1);
    assert_eq!(scene.node.held(BlobSource::IntroQueue), [[]; 0]);
}

#[tokio::test(start_paused = true)]
async fn a_grant_whose_work_is_cut_is_kept_after_one_fetch_more() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.text(0, b"with a grant").await;
    let mut receiver = scene.receiver();

    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"with a grant");
    assert!(!scene.holds_the_grant_of(0), "its list is on its way");
    receiver.confirm_delivered().await.unwrap();
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());

    assert!(scene.holds_the_grant_of(0));
    assert_eq!(
        scene.lists_asked(),
        2,
        "one for the name, one for the grant"
    );
}

#[tokio::test(start_paused = true)]
async fn the_replies_of_one_message_keep_their_order_over_the_windows() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    let mut receiver = scene.receiver();

    let queued = scene.queued_for(0);
    let mut seen = Vec::new();
    for _ in 0..2 * ENOUGH {
        let _ = scene.time.read(&mut receiver, 1).await;
        let state = (
            scene.holds_the_grant_of(0),
            scene.blobs_delivered() == 1,
            scene.queued_for(0) > queued,
        );
        if seen.last() != Some(&state) {
            seen.push(state);
        }
    }

    // The grant, then the answer, then the acknowledgement.
    let expected = [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ];
    assert_eq!(seen, expected);
}

/// One poll, so a delivery that is not seen fails here and leaves no wait without an end.
#[tokio::test(start_paused = true)]
async fn a_delivery_that_is_out_has_the_connection_of_the_queue() {
    let mut scene = Unlocked::with(&["alice"]).await;
    scene.lists.set(Some(Duration::ZERO));
    scene.first_text(0, b"through the queue").await;
    let mut receiver = scene.receiver();
    assert!(!receiver.after_open.delivers_an_answer());

    let came = scene.time.during(receiver.poll()).await;

    assert_eq!(named(came.unwrap()).0, b"through the queue");
    assert_eq!(scene.queue.sent(), 1, "the answer is on its way");
    assert!(receiver.after_open.delivers_an_answer());
}

#[tokio::test(start_paused = true)]
async fn a_device_that_is_removed_while_its_answer_is_on_its_way_sends_nothing_more() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    let removal = scene
        .bob
        .removal_by_another_handle(&scene.time.environment(), |_| {});
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");
    scene.reads_until_the_answer_is_out(&mut receiver).await;

    removal();
    scene.time.passes(SLOW).await;
    let ended = scene.time.during(receiver.poll()).await;

    assert!(matches!(ended, Err(SdkError::OwnDeviceRemoved)));
    assert_eq!(scene.blobs_delivered(), 0, "the blob stays here");
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_is_refused_after_a_cut_call_was_sealed_once_and_arms_its_device_once() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    scene.queue.refuse();
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");
    scene.reads_until_the_answer_is_out(&mut receiver).await;
    assert_eq!(scene.record_of(0), None, "the call was cut, not refused");

    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());

    assert_eq!(scene.queue.sent(), 1, "one ticket, for the same bytes");
    assert_eq!(
        scene.record_of(0),
        Some(nobody_told(&scene.friends[0].id()))
    );
    let profile = &scene.bob.profile;
    let record = profile.pending_fanouts().unwrap().records.remove(0);
    profile.finish_fanout(&record).unwrap();
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!((scene.queue.sent(), scene.record_of(0)), (1, None), "once");
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_is_given_up_after_two_minutes_arms_nothing_and_leaves_its_turn() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.first_text(0, b"through the queue").await;
    let again = scene.friends[0]
        .first_message_to(&mut scene.bob, b"again")
        .await;
    let mut receiver = scene.receiver();
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"through the queue");
    scene.reads_until_the_answer_is_out(&mut receiver).await;

    scene.time.passes_at_once(Duration::from_secs(121)).await;
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!((scene.queue.sent(), scene.record_of(0)), (1, None));

    scene.node.put(BlobSource::IntroQueue, again);
    let came = scene.time.read(&mut receiver, ENOUGH).await;
    assert_eq!(named(came).0, b"again");
    assert!(scene.time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(scene.blobs_delivered(), 1, "the next message is answered");
}

#[tokio::test(start_paused = true)]
async fn a_message_is_handed_out_two_seconds_after_its_open_with_silent_nodes() {
    let mut scene = Unlocked::with_grants(&["alice", "carol"], Grants::OnTheirWay).await;
    for friend in &scene.friends {
        let bob = &scene.bob.profile;
        let contact = bob
            .accept_contact_crypto(&friend.id(), &friend.identity_doc, &friend.device_list)
            .unwrap();
        bob.note_lists_fetched_for_a_test(&contact);
    }
    scene.lists.set(None);
    scene.queue.set(None);
    scene.first_text(0, b"from alice").await;
    scene.first_text(1, b"from carol").await;
    let mut receiver = scene.receiver();

    for text in [&b"from alice"[..], b"from carol"] {
        let began = scene.time.wall.now();
        let came = scene.time.during(receiver.poll()).await.unwrap();
        assert_eq!(named(came).0, text);
        let waited = scene.time.wall.now().duration_since(began).unwrap();
        assert!(waited <= 2 * SECOND, "a poll has no window: {waited:?}");
    }
}

/// Bob, who shows no text again that he showed before, and owes its acknowledgement: the work of it
/// begins here, and asks for the list of alice.
async fn begins_an_acknowledgement(scene: &Unlocked, receiver: &mut SlowReceiver<'_>) {
    let now = crate::test_network::SENT_MS;
    scene.bob.profile.plant_shown_id_for_a_test(
        &scene.friends[0].id(),
        &id_of(9),
        (now / 1000, now),
    );
    let due = AckDue::shown_again_for_a_test(scene.friends[0].remote(), id_of(9));
    let replies = Replies {
        ack: Some(due),
        ..Replies::default()
    };
    let work = receiver.finish_open(replies, false);
    let cut = timeout(&TokioTimer, Duration::from_millis(1), work).await;
    assert!(cut.is_err(), "the seal waits for a list");
    assert_eq!(scene.lists_asked(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_acknowledgement_of_a_copy_shown_before_is_owed_when_its_work_is_cut() {
    let scene = Unlocked::with(&["alice"]).await;
    scene.lists.set(None);
    let queued = scene.queued_for(0);
    assert_eq!(scene.bob.profile.owed_acks(None).len(), 0);
    let mut receiver = scene.receiver();

    begins_an_acknowledgement(&scene, &mut receiver).await;
    drop(receiver);

    assert_eq!(scene.bob.profile.owed_acks(None).len(), 1, "not lost");
    assert_eq!(scene.queued_for(0), queued);
}

#[tokio::test(start_paused = true)]
async fn an_acknowledgement_is_given_up_two_minutes_after_its_work_began_and_stays_owed() {
    let [two, moment] = [120_000, 1].map(Duration::from_millis);
    for (away, requests) in [(two, 2), (two + moment, 1)] {
        let scene = Unlocked::with(&["alice"]).await;
        scene.lists.set(None);
        let mut receiver = scene.receiver();
        begins_an_acknowledgement(&scene, &mut receiver).await;

        scene.time.passes_at_once(away).await;
        receiver.desk().look();

        assert_eq!(scene.lists_asked(), requests, "after {away:?}");
        assert_eq!(receiver.after_open.is_busy(), requests == 2);
        assert_eq!(scene.bob.profile.owed_acks(None).len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn on_a_healthy_line_nothing_is_asked_twice() {
    let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
    scene.lists.set(Some(Duration::from_millis(50)));
    scene.queue.set(Some(Duration::from_millis(50)));
    scene.first_text(0, b"one").await;
    let mut receiver = scene.receiver();

    let came = scene.time.during(receiver.poll()).await.unwrap();

    assert_eq!(named(came).0, b"one");
    assert_eq!(scene.lists_asked(), 2, "for the name and for the grant");
    assert_eq!(scene.queue.sent(), 2, "a ticket and the blob");
    assert_eq!(scene.queued_for(0), 2, "both texts are acknowledged");
}

#[tokio::test(start_paused = true)]
async fn two_messages_of_a_device_whose_answer_waits_get_one_answer() {
    // With a node that is silent the fan-out takes the device over, which stops a second one too.
    for (line, sent) in [(Some(SLOW), 2), (None, 1)] {
        let mut scene = Unlocked::with_grants(&["alice"], Grants::OnTheirWay).await;
        scene.queue.set(line);
        scene.first_text(0, b"one").await;
        scene.first_text(0, b"two").await;
        let mut receiver = scene.receiver();

        let mut came = Vec::new();
        for _ in 0..2 {
            came.push(named(scene.time.read(&mut receiver, ENOUGH).await).0);
        }
        receiver.confirm_delivered().await.unwrap();
        scene.reads_until_the_answer_is_out(&mut receiver).await;
        assert!(scene.time.read(&mut receiver, 4 * ENOUGH).await.is_none());

        came.sort();
        assert_eq!(came, [b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(scene.queue.sent(), sent, "answered after {line:?}");
        assert!(scene.holds_the_grant_of(0));
    }
}

#[tokio::test(start_paused = true)]
async fn one_answer_waits_for_each_device_at_a_time() {
    let scene = Unlocked::with(&["alice", "carol"]).await;
    scene.queue.set(None);
    let [alice, carol] = [0, 1].map(|friend| scene.friends[friend].remote());
    let mut receiver = scene.receiver();

    for sender in [alice, alice, carol] {
        let replies = Replies {
            answer: Some(IntroAnswer::for_a_test(sender)),
            ..Replies::default()
        };
        let work = receiver.finish_open(replies, true);
        scene.time.during(work).await;
    }

    assert_eq!(scene.queue.sent(), 1, "the first answer is still out");
    let entries = receiver.after_open.entries.iter();
    let waiting = entries.filter_map(|entry| entry.answer.as_ref());
    let devices: Vec<_> = waiting
        .map(|answer| *answer.token.sender_for_a_test().account_id())
        .collect();
    assert_eq!(devices, [*alice.account_id(), *carol.account_id()]);
}

#[tokio::test(start_paused = true)]
async fn the_replies_of_one_page_of_messages_wait_and_what_is_owed_beyond_them_is_tried_later() {
    let scene = Unlocked::with(&["alice"]).await;
    let mut receiver = scene.receiver();
    let work = &mut receiver.after_open;
    work.owed_settled = true;

    for _ in 0..64 {
        work.queue_settle_of(scene.friends[0].id());
    }
    assert_eq!((work.entries.len(), work.owed_settled), (64, true));
    work.queue_settle_of(scene.friends[0].id());

    assert_eq!((work.entries.len(), work.owed_settled), (64, false));
}
