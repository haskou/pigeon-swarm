// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of a message request from the receive to the decision of the user (ADR 0021 section
//! 2.7.1, "The texts of a request"): a text is stored with its request and its owed id in the
//! transaction of the ratchet step, or nothing is; a text over the bound of the request is not kept
//! and not acknowledged; and an acceptance moves the texts of the listed devices into the chat, in
//! order and once, and deletes the others. Real `SQLCipher` files, real libsignal sessions and
//! signed records; the node is the mesh double.

use pigeon_crypto::log_forms::Watched;
use pigeon_store::{
    error::{MessageRequestError, StoreError},
    history::Direction,
    seen_messages::Seen,
};

use super::{
    base_key_lists::is_refused_as_a_replay,
    grants::with_mailbox,
    history::{SharedDirectory, fill_to_the_conversation_bound},
    outbox_resend::texts_of,
    pending_scene::{Kept, both_devices_list, parties, start, two_devices},
    request_ack::settle,
    request_delete::holds_request_of,
    seen_messages::{
        entry, established, holds_grant_of, id, open_in, queued_for, request_texts, send_id, texts,
    },
    send_conflict::OtherHandle,
    *,
};
use crate::{
    error::StoreCause,
    messenger::{AcceptReport, SendReport},
    profile::{
        HistoryWriteError, directory::stored_contacts::tests::set_before_accept_commit,
        history::fault_hook, tests::log_capture::Capture,
    },
};

/// More than half of what one request may hold, so the second text of this length does not fit.
const LONG_TEXT: usize = 40_000;

fn digits(of: &Party) -> String {
    pigeon_crypto::hex::encode(of.account_id().as_bytes())
}

/// The names of the text rows of the request of `from`.
fn text_rows(owner: &Party, from: &Party) -> Vec<String> {
    owner
        .profile
        .database
        .names_with_prefix(&format!("message-request.v1.t.{}.", digits(from)))
        .unwrap()
}

/// Whether the profile of `owner` says that a text of the request of `from` was not kept.
fn says_not_kept(owner: &Party, from: &Party) -> bool {
    let account = crate::identifiers::AccountId::from_crypto(from.account_id());
    let texts = owner.profile.message_request_texts(&account).unwrap();
    texts.text_not_kept()
}

fn is_owed(owner: &Party, from: &Party, number: u8) -> bool {
    matches!(entry(owner, from, &id(number)), Some(Seen::Owed(_)))
}

/// Overwrites the row `name` of `owner`, which exists, with bytes that no store writes; returns
/// what it held.
fn damage(owner: &Party, name: &str) -> Vec<u8> {
    let held = owner.profile.database.get(name).unwrap();
    owner.plant_row_at(name, &[9, 9]);
    held.expect("the row exists").to_vec()
}

/// Every write of a text of a request fails while the guard lives.
fn broken_writes() -> impl Sized {
    fault_hook::set(|| Err(StoreError::BackendFault(None)))
}

// The receive.

#[tokio::test]
async fn a_first_and_a_later_text_are_stored_with_their_owed_ids_and_neither_is_handed_out() {
    let (alice, mut bob) = established().await;
    assert_eq!(request_texts(&bob, &alice), [b"first".to_vec()]);
    assert!(is_owed(&bob, &alice, 1), "the first text is owed");
    let later = send_id(&alice, &mut bob, b"later", id(2)).await;
    assert!(!starts_session(&later));

    let received = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"))
        .open(&bob.account, &later);

    let Ok(Received::Request(account)) = received else {
        panic!("{received:?}");
    };
    assert_eq!(account, alice.account_id());
    assert_eq!(
        request_texts(&bob, &alice),
        [b"first".to_vec(), b"later".to_vec()]
    );
    assert!(is_owed(&bob, &alice, 2), "the later text is owed");
    assert_eq!(texts(&bob, &alice), Vec::<Vec<u8>>::new(), "no chat row");
}

/// The profile cannot write: before the text row, because the head of its request does not read
/// back, and after the text row and the owed id.
#[tokio::test]
async fn a_fault_at_a_write_leaves_every_row_as_it_was_and_the_blob_opens_again() {
    for before_the_row in [true, false] {
        let (alice, mut bob) = established().await;
        let later = send_id(&alice, &mut bob, b"later", id(2)).await;
        let head = format!("message-request.v1.a.{}", digits(&alice));
        let intact = before_the_row.then(|| damage(&bob, &head));
        let fault = (!before_the_row).then(broken_writes);
        let before = every_row_of(&bob);

        let refused = open(&bob, &later);

        assert!(
            matches!(refused, Err(ReceiveError::Store(_))),
            "{refused:?}"
        );
        assert_eq!(every_row_of(&bob), before);
        drop(fault);
        if let Some(intact) = intact {
            bob.plant_row_at(&head, &intact);
        }
        assert_eq!(open(&bob, &later).unwrap().as_slice(), b"later");
        assert_eq!(text_rows(&bob, &alice).len(), 2);
    }
}

#[tokio::test]
async fn a_first_message_whose_write_fails_leaves_no_request_and_opens_again() {
    let mut alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    let first = send_id(&bob, &mut alice, b"may I?", id(2)).await;
    let before = every_row_of(&alice);
    let fault = broken_writes();

    let refused = open(&alice, &first);

    assert!(
        matches!(refused, Err(ReceiveError::Store(_))),
        "{refused:?}"
    );
    assert_eq!(every_row_of(&alice), before);
    assert!(!holds_request_of(&alice, &bob));
    drop(fault);
    assert_eq!(open(&alice, &first).unwrap().as_slice(), b"may I?");
    assert!(is_owed(&alice, &bob, 2));
}

#[tokio::test]
async fn after_a_restart_the_text_is_with_its_request_and_its_blob_is_refused_for_good() {
    let (alice, mut bob) = established().await;
    let later = send_id(&alice, &mut bob, b"later", id(2)).await;
    open(&bob, &later).unwrap();

    bob.restart();

    assert_eq!(
        request_texts(&bob, &alice),
        [b"first".to_vec(), b"later".to_vec()]
    );
    let before = every_row_of(&bob);
    let replayed = open(&bob, &later);
    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
    assert_eq!(every_row_of(&bob), before);
}

#[tokio::test]
async fn a_text_over_the_bound_is_not_kept_not_owed_and_arrives_in_the_chat_when_sealed_again() {
    let (mut alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    let long = |letter: &str| letter.repeat(LONG_TEXT).into_bytes();
    let fits = send_id(&alice, &mut bob, &long("a"), id(2)).await;
    open(&bob, &fits).unwrap();
    assert!(!says_not_kept(&bob, &alice), "control: the first one fits");
    let over = send_id(&alice, &mut bob, &long("b"), id(3)).await;
    let short = send_id(&alice, &mut bob, b"short", id(4)).await;

    let opened = open(&bob, &over);

    assert!(
        matches!(opened.as_deref(), Ok(Received::Request(_))),
        "the blob is done: {opened:?}"
    );
    assert!(says_not_kept(&bob, &alice));
    assert!(entry(&bob, &alice, &id(3)).is_none(), "it is never owed");
    // A shorter text still fits, and the older ones stay.
    open(&bob, &short).unwrap();
    assert_eq!(
        request_texts(&bob, &alice),
        [b"first".to_vec(), long("a"), b"short".to_vec()]
    );

    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    assert_eq!(
        settle(&bob, &mut alice, None).await,
        3,
        "one acknowledgement for each stored text and none for the other"
    );
    // The one new seal of the sender is judged again: the account is accepted now.
    let again = send_id(&alice, &mut bob, &long("b"), id(3)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (received, replies) = open_in(&bob, &mut inbox, &again).unwrap();
    assert_eq!(received.as_slice(), long("b"));
    assert!(replies.ack.is_some(), "it is acknowledged");
    assert_eq!(texts(&bob, &alice).first(), Some(&long("b")));
}

/// The list that names the device of the sender was served in this open: the request still
/// decides where the text goes.
#[tokio::test]
async fn a_confirmed_sender_with_an_open_request_writes_no_chat_row() {
    for accepted in [false, true] {
        let (alice, mut bob) = established().await;
        let contact = bob
            .profile
            .contact_crypto(&alice.account_id())
            .unwrap()
            .unwrap();
        bob.profile.note_lists_fetched_for_a_test(&contact);
        if accepted {
            bob.profile.accept_request_for_a_test(&alice.account_id());
        }
        let held = texts(&bob, &alice).len();
        let later = send_id(&alice, &mut bob, b"later", id(2)).await;

        open(&bob, &later).unwrap();

        let in_chat = texts(&bob, &alice).len() - held;
        assert_eq!(in_chat, usize::from(accepted), "accepted: {accepted}");
        assert_eq!(
            text_rows(&bob, &alice).len(),
            if accepted { 0 } else { 2 },
            "accepted: {accepted}"
        );
    }
}

#[tokio::test]
async fn a_damaged_head_of_one_account_never_holds_the_messages_of_another_one() {
    let (alice, mut bob) = established().await;
    let carol = party("carol", 3).await;
    bob.profile
        .damage_request_head_for_a_test(&alice.account_id());
    let damaged = send_id(&alice, &mut bob, b"later", id(2)).await;
    let refused = open(&bob, &damaged);
    assert!(
        matches!(
            refused,
            Err(ReceiveError::Store(StoreCause(StoreError::MessageRequest(
                MessageRequestError::RequestMalformed
            ))))
        ),
        "{refused:?}"
    );

    for (number, text) in [(5, &b"from carol"[..]), (6, b"again")] {
        let sealed = send_id(&carol, &mut bob, text, id(number)).await;
        assert_eq!(open(&bob, &sealed).unwrap().as_slice(), text);
    }

    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    assert!(!holds_request_of(&bob, &alice));
    assert_eq!(request_texts(&bob, &carol).len(), 2);
}

// The acceptance.

/// The user actions of the messenger that accept the writer of a request.
#[derive(Clone, Copy, Debug)]
enum Action {
    Accept,
    FirstSend,
}

const ACTIONS: [Action; 2] = [Action::Accept, Action::FirstSend];

/// What an action answered: how many texts it deleted.
impl Action {
    async fn run(self, run: &mut Kept<'_>) -> Result<usize, SdkError> {
        match self {
            Self::Accept => run
                .messenger
                .accept(&mut run.inbox, &run.card, &run.network)
                .await
                .map(|accepted| AcceptReport::request_texts_deleted(&accepted)),
            Self::FirstSend => run
                .send(b"my reply")
                .await
                .map(|sent| SendReport::request_texts_deleted(&sent)),
        }
    }
}

/// Alice holds the request of Bob with the texts `numbered`, whose ids are 1, 2 and so on.
async fn asked_with(
    numbered: &[&[u8]],
) -> (
    Party,
    Party,
    super::history::OneNode,
    pigeon_platform::clock::ManualClock,
) {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    for (number, text) in (1..).zip(numbered) {
        let sealed = send_id(&bob, &mut alice, text, id(number)).await;
        open(&alice, &sealed).unwrap();
    }
    (alice, bob, node, clock)
}

fn received(text: &str) -> (String, Direction) {
    (text.to_owned(), Direction::Received)
}

#[tokio::test]
async fn an_acceptance_moves_the_texts_once_in_order_and_the_reply_comes_last() {
    for action in ACTIONS {
        let (alice, bob, node, clock) = asked_with(&[b"one", b"two", b"three"]).await;
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;

        let deleted = action.run(&mut run).await.unwrap();

        assert_eq!(deleted, 0, "{action:?}");
        // The page is newest first.
        let mut chat = vec![received("three"), received("two"), received("one")];
        if matches!(action, Action::FirstSend) {
            chat.insert(0, ("my reply".to_owned(), Direction::Sent));
        }
        assert_eq!(texts_of(&alice, &bob), chat, "{action:?}");
        assert_eq!(text_rows(&alice, &bob), Vec::<String>::new(), "{action:?}");
        assert!(!holds_request_of(&alice, &bob), "{action:?}");

        // A second acceptance finds no request and moves nothing.
        run.messenger
            .accept(&mut run.inbox, &run.card, &run.network)
            .await
            .unwrap();
        assert_eq!(texts_of(&alice, &bob), chat, "{action:?}");
    }
}

#[tokio::test]
async fn a_crash_before_the_commit_leaves_the_request_whole_and_after_it_the_chat() {
    for action in ACTIONS {
        let (mut alice, bob, node, clock) = asked_with(&[b"one", b"two"]).await;
        let at_the_gap = std::rc::Rc::new(std::cell::RefCell::new(None));
        {
            let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
            // The file as a crash between the two commits leaves it, read by another handle.
            let other = OtherHandle::of(&alice, &bob);
            let (seen, account) = (std::rc::Rc::clone(&at_the_gap), bob.account_id());
            let hook = set_before_accept_commit(move || {
                let public = crate::identifiers::AccountId::from_crypto(account);
                let kept = other.profile.message_request_texts(&public).unwrap();
                let chat = other.profile.history_page(&account, None, 100).unwrap();
                *seen.borrow_mut() = Some((
                    kept.texts().len(),
                    chat.messages().len(),
                    other.profile.is_correspondent_crypto(&account).unwrap(),
                ));
            });
            action.run(&mut run).await.unwrap();
            drop(hook);
        }

        assert_eq!(*at_the_gap.borrow(), Some((2, 0, false)), "{action:?}");
        alice.restart();
        assert!(
            alice
                .profile
                .is_correspondent_crypto(&bob.account_id())
                .unwrap(),
            "{action:?}"
        );
        let chat = texts_of(&alice, &bob);
        assert_eq!(
            chat[chat.len() - 2..],
            [received("two"), received("one")],
            "{action:?}"
        );
        assert_eq!(text_rows(&alice, &bob), Vec::<String>::new(), "{action:?}");
    }
}

#[tokio::test]
async fn a_full_history_refuses_a_request_with_texts_before_any_node_and_accepts_one_with_none() {
    for with_text in [true, false] {
        let asked: &[&[u8]] = if with_text { &[b"one"] } else { &[] };
        let (alice, bob, node, clock) = asked_with(asked).await;
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
        if !with_text {
            alice
                .profile
                .write_request_head_for_a_test(&bob.account_id(), 100)
                .unwrap();
        }
        fill_to_the_conversation_bound(&alice, &bob);
        let (before, requests) = (every_row_of(&alice), run.requests());

        let answer = Action::Accept.run(&mut run).await;

        if with_text {
            assert_eq!(
                answer,
                Err(SdkError::HistoryWrite(HistoryWriteError::ConversationFull))
            );
            assert_eq!(run.requests(), requests, "no node was asked");
            assert_eq!(every_row_of(&alice), before, "the request is as it was");
        } else {
            assert_eq!(answer, Ok(0));
            assert!(
                alice
                    .profile
                    .is_correspondent_crypto(&bob.account_id())
                    .unwrap()
            );
        }
    }
}

/// Bob has two devices and each wrote; the list that the acceptance fetches names the first only.
#[tokio::test]
async fn the_text_of_a_removed_device_is_deleted_counted_and_never_acknowledged() {
    for action in ACTIONS {
        let clock = start();
        let (mut alice, mut bob, second, node, _directory) = two_devices(&clock).await;
        share_one_document(&bob, &second, &node).await;
        with_mailbox(&alice, b"public");
        let listed = send_id(&bob, &mut alice, b"from the listed one", id(1)).await;
        let removed = send_id(&second, &mut alice, b"from the removed one", id(2)).await;
        for sealed in [&listed, &removed] {
            open(&alice, sealed).unwrap();
        }
        assert_eq!(request_texts(&alice, &bob).len(), 2);
        {
            let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
            run.serve(list_without(&bob, &second)).await;

            let deleted = action.run(&mut run).await.unwrap();

            assert_eq!(deleted, 1, "{action:?}");
        }
        let chat: Vec<_> = texts_of(&alice, &bob)
            .into_iter()
            .filter(|(_, direction)| *direction == Direction::Received)
            .collect();
        assert_eq!(chat, [received("from the listed one")], "{action:?}");
        assert_eq!(text_rows(&alice, &bob), Vec::<String>::new(), "{action:?}");

        let settled_by_the_run = usize::from(!is_owed(&alice, &bob, 1));
        holds_grant_of(&alice, &bob);
        let queued = settle(&alice, &mut bob, None).await;
        assert_eq!(settled_by_the_run + queued, 1, "{action:?}: one text, one");
        assert!(!is_owed(&alice, &bob, 2), "{action:?}: it is owed nothing");
        let second_address = SessionRecordAddress::of(&second.remote()).unwrap();
        let to_the_removed = alice
            .profile
            .queue_head(&second_address, &OwnMailboxes::unread(b"public"))
            .unwrap();
        assert!(to_the_removed.is_none(), "{action:?}");
    }
}

/// Both devices of Bob keep the one document of their account and the list that names them, and
/// `node` serves both.
async fn share_one_document(bob: &Party, second: &Party, node: &super::history::OneNode) {
    let (identity, identity_pq) = (
        bob.account.identity().unwrap(),
        bob.account.identity_pq().unwrap(),
    );
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let doc = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(FIRST_VERSION + 1, networks, None)
        .unwrap();
    let list = both_devices_list(bob, second, FIRST_VERSION + 2);
    for device in [bob, second] {
        device
            .profile
            .keep_published_records(&bob.account_id(), &doc, &list)
            .unwrap();
    }
    let shared = SharedDirectory::of(std::sync::Arc::clone(&node.directory));
    let mut directory = DirectoryClient::new(shared);
    for (kind, record) in [
        (RecordKind::IdentityDoc, doc),
        (RecordKind::DeviceList, list),
    ] {
        directory
            .publish_record_proto(kind, record, crate::port::SendPermit::for_test())
            .await
            .unwrap();
    }
}

/// The list of Bob's account that revokes `second`.
fn list_without(bob: &Party, second: &Party) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    for party in [bob, second] {
        let key = super::revoked_support::key_of(party);
        devices.add(party.account.device_id(), key).unwrap();
    }
    devices
        .revoke(&super::revoked_support::key_of(second))
        .unwrap();
    super::confirmation::alices_list(bob, FIRST_VERSION + 3, &devices)
}

#[tokio::test]
async fn an_acceptance_that_no_list_was_served_for_is_refused_while_a_text_is_left() {
    let (alice, bob) = established().await;
    let before = every_row_of(&bob);

    let refused = bob.profile.add_correspondent_crypto(&alice.account_id());

    assert!(
        matches!(
            &refused,
            Err(SdkError::Store(StoreCause(StoreError::MessageRequest(
                MessageRequestError::RequestTextsLeft
            ))))
        ),
        "{refused:?}"
    );
    assert_eq!(every_row_of(&bob), before);
    assert_eq!(queued_for(&bob, &alice), 0);
}

// The log.

#[tokio::test]
async fn no_log_line_names_a_text_of_a_request_or_its_account() {
    let capture = Capture::install();
    let planted = "a planted text of a stranger that no log may print";
    let long = "z".repeat(LONG_TEXT);
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let (carol, dave) = (party("carol", 3).await, party("dave", 3).await);
    for (from, number) in [(&bob, 1), (&carol, 5)] {
        for (offset, text) in [planted, &long, &long].into_iter().enumerate() {
            let number = number + u8::try_from(offset).unwrap();
            let sealed = send_id(from, &mut alice, text.as_bytes(), id(number)).await;
            open(&alice, &sealed).unwrap();
        }
        assert!(
            says_not_kept(&alice, from),
            "stored, and dropped at the bound"
        );
    }
    // One request is deleted, the other one accepted.
    alice
        .profile
        .delete_message_request(&carol.account_id())
        .unwrap();
    {
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
        Action::Accept.run(&mut run).await.unwrap();
    }
    // A write that fails.
    let failing = send_id(&dave, &mut alice, planted.as_bytes(), id(9)).await;
    let fault = broken_writes();
    let refused = open(&alice, &failing);
    assert!(
        matches!(
            refused,
            Err(ReceiveError::Store(StoreCause(StoreError::BackendFault(
                None
            ))))
        ),
        "{refused:?}"
    );
    drop(fault);
    let [bob_id, carol_id, dave_id] = [&bob, &carol, &dave].map(Party::account_id);
    let watched = [
        Watched::text("text", planted),
        Watched::text("long text", &long),
        Watched::bytes("account", bob_id.as_bytes()),
        Watched::bytes("other account", carol_id.as_bytes()),
        Watched::bytes("last account", dave_id.as_bytes()),
    ];

    capture.assert_prints_none_of(&watched);

    // The control: the capture sees a line that does print the text.
    tracing::warn!(text = planted, "control line");
    assert!(
        !capture.leaks(&watched).is_empty(),
        "the capture reads what the product logs"
    );
}
