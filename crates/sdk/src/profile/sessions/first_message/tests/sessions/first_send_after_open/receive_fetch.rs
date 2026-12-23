// SPDX-License-Identifier: AGPL-3.0-only
//! The fetch of a held contact's list that a receiver makes when a message of the contact
//! opened and no list of this open names its device (ADR 0002 section 2.10, R7 receive side).
//! The real stack: real profiles, real sessions, the production `Receiver` over scripted
//! nodes, and the production directory connection over a node double that serves the lists a
//! test gives it and counts the list requests it gets.
//!
//! The trigger is the open of the message, never the claim of its envelope: the first open
//! authenticates the device on the stored session (or binds the first message to a device the
//! contact rules accepted) and is rolled back; the receiver fetches the contact's list once
//! per contact per open and opens the blob once more, and that second open is final.

use std::{
    collections::HashMap,
    future::{Future, pending, ready},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_core::{account::Account, envelope::Envelope};
use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind},
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};

use super::{
    super::{
        grants::{grant_only, may_grant, with_mailbox},
        seen_messages::{entry, id, seen_names, send_id},
    },
    receive_standing::{alice_wrote_to_bob, is_unconfirmed_with, restored_with_a_thief},
    *,
};
use crate::{
    error::{IntroSendError, TransportError},
    messenger::Receiver,
    own_recheck::OwnListLearner,
    port::{
        DirectoryNode, IntroNode, IntroSigner, OutboundNode, OwnIntroQueue, OwnMailboxNode,
        PutPermit, SendPermit, ViaClient,
    },
    profile::{ContactListLearner, ReceiverDirectory},
};

/// What the directory double serves and what it was asked.
#[derive(Default)]
struct Served {
    /// The `DeviceList` of each account, by the bytes of the account id.
    lists: HashMap<Vec<u8>, Vec<u8>>,
    /// The list requests the node got, answered or not.
    asked: usize,
    /// The node does not answer.
    down: bool,
}

/// A directory node that serves the list a test gave it for the account asked, and nothing else.
#[derive(Clone, Default)]
struct Lists(Arc<Mutex<Served>>);

impl Lists {
    /// A node that serves the list `party` published.
    fn of(party: &Party) -> Self {
        let lists = Self::default();
        lists.serve(party, party.device_list.clone());
        lists
    }

    /// From now on the node serves `list` for the account of `party`.
    fn serve(&self, party: &Party, list: Vec<u8>) {
        self.0
            .lock()
            .unwrap()
            .lists
            .insert(party.account_id().as_bytes().to_vec(), list);
    }

    fn set_down(&self, down: bool) {
        self.0.lock().unwrap().down = down;
    }

    /// How many list requests the node got.
    fn asked(&self) -> usize {
        self.0.lock().unwrap().asked
    }
}

impl DirectoryNode for Lists {
    fn node_peer_id(&self) -> Vec<u8> {
        b"lists".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let mut served = self.0.lock().unwrap();
        let answer = match request {
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                account_id,
            } => {
                served.asked += 1;
                if served.down {
                    Err(TransportError::TimedOut)
                } else {
                    Ok(served.lists.get(account_id.as_slice()).map_or_else(
                        || DirectoryResponse::error(ErrorCode::NotFound),
                        |record| DirectoryResponse::FetchRecord {
                            record: record.clone(),
                        },
                    ))
                }
            }
            _ => Ok(DirectoryResponse::error(ErrorCode::Invalid)),
        };
        ready(answer)
    }
}

/// The class N connection of a receiver: it fetches the list of a held contact on the production
/// connection over [`Lists`] and has no other duty, so every request it makes is that fetch.
struct Contacts {
    connection: DirectoryClient<Lists>,
    /// The fetch starts and never ends.
    hangs: bool,
}

impl Contacts {
    fn over(lists: &Lists) -> Self {
        Self {
            connection: DirectoryClient::new(lists.clone()),
            hangs: false,
        }
    }

    fn hanging(lists: &Lists) -> Self {
        Self {
            connection: DirectoryClient::new(lists.clone()),
            hangs: true,
        }
    }
}

impl OwnListLearner for Contacts {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

impl ContactListLearner for Contacts {
    fn learn_contact_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        peer: &'call AccountId,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        if self.hangs {
            return Box::pin(pending());
        }
        self.connection.learn_contact_list(profile, peer)
    }
}

impl ReceiverDirectory for Contacts {
    fn contacts(&mut self) -> Option<&mut dyn ContactListLearner> {
        Some(self)
    }
}

/// A connection with a duty other than the fetch of a contact's list: it fetches none.
struct OwnListOnly;

impl OwnListLearner for OwnListOnly {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

impl ReceiverDirectory for OwnListOnly {}

/// Both connections of a receiver: the node serves `mailbox` from the own mailbox and `intro` from
/// the own intro queue, and confirms and writes nothing.
#[derive(Clone, Default)]
struct Queues {
    mailbox: Vec<Vec<u8>>,
    intro: Vec<Vec<u8>>,
}

impl OwnMailboxNode for Queues {
    fn register(
        &mut self,
        _record: &pigeon_crypto::mailbox_registration::MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        None
    }

    fn fetch(
        &mut self,
        _mailbox_key: &pigeon_crypto::mailbox_key::MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(self.mailbox.clone()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &pigeon_crypto::mailbox_key::MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

impl IntroNode for Queues {
    fn send_intro(
        &mut self,
        _device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        ready(Err(IntroSendError::TicketRefused))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(self.intro.clone()))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

impl OutboundNode for Queues {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn pigeon_crypto::mailbox_write_proof::PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

/// The receiver of `alice` over the blobs of its two sources, built the way the product builds it.
fn receiver_over<'profile>(
    alice: &'profile Party,
    (mailbox, intro): (Vec<Vec<u8>>, Vec<Vec<u8>>),
    directory: Option<Box<dyn ReceiverDirectory + 'profile>>,
) -> Receiver<'profile, Queues, Queues> {
    let record = alice
        .profile
        .vault
        .mailbox(&alice.profile.database, &public())
        .unwrap()
        .expect("the profile has its mailbox (may_grant)");
    Receiver::over_for_tests(
        &alice.profile,
        Arc::new(alice.profile.device_account().unwrap()),
        (
            Queues {
                mailbox,
                intro: Vec::new(),
            },
            Queues {
                mailbox: Vec::new(),
                intro,
            },
        ),
        record,
        directory,
    )
}

/// Every message the receiver hands out, in order, until a poll has nothing more.
async fn drain(receiver: &mut Receiver<'_, Queues, Queues>) -> Vec<InboxOutcome> {
    let mut outcomes = Vec::new();
    while let Some(outcome) = receiver.poll().await.unwrap() {
        outcomes.push(outcome);
        assert!(outcomes.len() <= 1_000, "the receiver has an end");
    }
    outcomes
}

/// What the receiver of `alice` hands out for `blobs` of its own mailbox, with the directory
/// connection of `lists`.
async fn read(alice: &Party, blobs: Vec<Vec<u8>>, lists: &Lists) -> Vec<InboxOutcome> {
    let mut receiver = receiver_over(
        alice,
        (blobs, Vec::new()),
        Some(Box::new(Contacts::over(lists))),
    );
    drain(&mut receiver).await
}

/// Whether `outcome` is the message `text` named as sent by the device of `from`.
fn is_named(outcome: &InboxOutcome, text: &[u8], from: &Party) -> bool {
    matches!(
        outcome,
        InboxOutcome::Message(shown, sender)
            if shown.as_slice() == text
                && sender.account_id_crypto() == &from.account_id()
                && sender.device_id() == SdkDeviceId::from_crypto(from.account.device_id())
    )
}

/// Whether `outcome` is the message `text` with no sender.
fn is_unnamed(outcome: &InboxOutcome, text: &[u8]) -> bool {
    matches!(outcome, InboxOutcome::UnconfirmedMessage(shown) if shown.as_slice() == text)
}

/// Alice wrote to Bob, Bob opened it, and Alice holds Bob as an accepted correspondent and has a
/// mailbox; Bob has a session with Alice's device.
async fn alice_holds_bob() -> (Party, Party) {
    let (alice, bob) = alice_wrote_to_bob().await;
    may_grant(&alice, &bob);
    (alice, bob)
}

// What a reopened profile does for a held contact.

#[tokio::test]
async fn a_reopened_profile_names_a_held_contact_after_one_receive_fetch() {
    let (mut alice, bob) = alice_holds_bob().await;
    let message = send(&bob, &mut alice, b"after the reopen").await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![message], &lists).await;

    assert_eq!(outcomes.len(), 1);
    assert!(
        is_named(&outcomes[0], b"after the reopen", &bob),
        "the sender is Bob's device"
    );
    assert_eq!(lists.asked(), 1, "one list request for the one message");
}

#[tokio::test]
async fn a_first_message_of_a_held_contact_after_reopen_is_named() {
    let mut alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    alice
        .profile
        .accept_contact_crypto(&bob.account_id(), &bob.identity_doc, &bob.device_list)
        .unwrap();
    may_grant(&alice, &bob);
    alice.restart();
    let first = send(&bob, &mut alice, b"hello again").await.unwrap();
    assert!(starts_session(&first), "Bob starts a session of his own");
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![first], &lists).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_named(&outcomes[0], b"hello again", &bob));
    assert_eq!(lists.asked(), 1);
}

#[tokio::test]
async fn the_confirmation_is_never_restored_so_two_opens_make_two_receive_fetches() {
    let (mut alice, bob) = alice_holds_bob().await;
    let lists = Lists::of(&bob);
    let mut counted = Vec::new();
    for text in [&b"in the first open"[..], b"in the second open"] {
        let message = send(&bob, &mut alice, text).await.unwrap();
        alice.restart();
        let outcomes = read(&alice, vec![message], &lists).await;
        assert!(is_named(&outcomes[0], text, &bob));
        counted.push(lists.asked());
    }

    assert_eq!(counted, [1, 2], "each open fetched the list once");
}

#[tokio::test]
async fn the_production_directory_connection_makes_the_receive_fetch_by_itself() {
    let (mut alice, bob) = alice_holds_bob().await;
    let message = send(&bob, &mut alice, b"production connection")
        .await
        .unwrap();
    alice.restart();
    let lists = Lists::of(&bob);
    let mut receiver = receiver_over(
        &alice,
        (vec![message], Vec::new()),
        Some(Box::new(DirectoryClient::new(lists.clone()))),
    );

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_named(&outcomes[0], b"production connection", &bob));
    assert_eq!(lists.asked(), 1);
}

#[tokio::test]
async fn two_messages_of_one_contact_make_one_receive_fetch() {
    let (mut alice, bob) = alice_holds_bob().await;
    let one = send(&bob, &mut alice, b"one").await.unwrap();
    let two = send(&bob, &mut alice, b"two").await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![one, two], &lists).await;

    assert_eq!(outcomes.len(), 2);
    assert!(is_named(&outcomes[0], b"one", &bob) && is_named(&outcomes[1], b"two", &bob));
    assert_eq!(lists.asked(), 1, "the second message needs no fetch");
}

#[tokio::test]
async fn two_contacts_make_two_receive_fetches() {
    let (mut alice, bob) = alice_holds_bob().await;
    let mut carol = party("carol", 3).await;
    let first = send(&alice, &mut carol, b"first").await.unwrap();
    open(&carol, &first).unwrap();
    alice
        .profile
        .add_correspondent_crypto(&carol.account_id())
        .unwrap();
    let from_bob = send(&bob, &mut alice, b"from Bob").await.unwrap();
    let from_carol = send(&carol, &mut alice, b"from Carol").await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);
    lists.serve(&carol, carol.device_list.clone());

    let outcomes = read(&alice, vec![from_bob, from_carol], &lists).await;

    assert_eq!(outcomes.len(), 2);
    assert!(is_named(&outcomes[0], b"from Bob", &bob));
    assert!(is_named(&outcomes[1], b"from Carol", &carol));
    assert_eq!(lists.asked(), 2, "one per contact");
}

#[tokio::test]
async fn a_contact_confirmed_by_a_send_in_this_open_makes_no_receive_fetch() {
    let (mut alice, mut bob) = alice_holds_bob().await;
    alice.restart();
    send(&alice, &mut bob, b"to Bob").await.unwrap();
    let message = send(&bob, &mut alice, b"after the send").await.unwrap();
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![message], &lists).await;

    assert!(is_named(&outcomes[0], b"after the send", &bob));
    assert_eq!(
        lists.asked(),
        0,
        "the send of this open fetched the list already"
    );
}

// What a failed or refused fetch leaves.

#[tokio::test]
async fn a_failed_receive_fetch_leaves_the_message_unnamed_and_is_not_retried_this_open() {
    let (mut alice, bob) = alice_holds_bob().await;
    let one = send(&bob, &mut alice, b"one").await.unwrap();
    let two = send(&bob, &mut alice, b"two").await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);
    lists.set_down(true);

    let outcomes = read(&alice, vec![one, two], &lists).await;

    assert_eq!(outcomes.len(), 2, "both are returned");
    assert!(is_unnamed(&outcomes[0], b"one") && is_unnamed(&outcomes[1], b"two"));
    assert_eq!(lists.asked(), 1, "no retry in this open");
}

#[tokio::test]
async fn the_next_open_asks_again_after_a_failed_receive_fetch() {
    let (mut alice, bob) = alice_holds_bob().await;
    let one = send(&bob, &mut alice, b"one").await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);
    lists.set_down(true);
    assert!(is_unnamed(
        &read(&alice, vec![one], &lists).await[0],
        b"one"
    ));
    let two = send(&bob, &mut alice, b"two").await.unwrap();
    alice.restart();
    lists.set_down(false);

    let outcomes = read(&alice, vec![two], &lists).await;

    assert!(is_named(&outcomes[0], b"two", &bob));
    assert_eq!(lists.asked(), 2);
}

#[tokio::test]
async fn a_refused_list_leaves_the_message_unnamed() {
    let (mut alice, bob) = alice_holds_bob().await;
    let carol = party("carol", 1).await;
    let message = send(&bob, &mut alice, b"from Bob").await.unwrap();
    alice.restart();
    let lists = Lists::default();
    // The node serves another account's list as Bob's: the contact rules refuse it.
    lists.serve(&bob, carol.device_list.clone());

    let outcomes = read(&alice, vec![message], &lists).await;

    assert!(is_unnamed(&outcomes[0], b"from Bob"));
    assert_eq!(lists.asked(), 1);
}

#[tokio::test]
async fn a_dropped_poll_during_the_receive_fetch_leaves_the_message_unnamed_on_the_next_read() {
    let (mut alice, bob) = alice_holds_bob().await;
    let message = send(&bob, &mut alice, b"cut").await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);
    let mut receiver = receiver_over(
        &alice,
        (vec![message], Vec::new()),
        Some(Box::new(Contacts::hanging(&lists))),
    );
    let cut = timeout(&TokioTimer, Duration::from_millis(50), receiver.poll()).await;
    assert!(cut.is_err(), "the fetch never ended: the poll was dropped");

    let after = receiver
        .poll()
        .await
        .unwrap()
        .expect("the next read opens it");

    assert!(
        is_unnamed(&after, b"cut"),
        "the try was marked: fail closed"
    );
}

// What does not trigger a fetch.

#[tokio::test]
async fn a_stranger_claiming_a_held_contact_makes_no_receive_fetch() {
    let (mut alice, bob) = alice_holds_bob().await;
    let carol = party("carol", 3).await;
    // Bob's envelope claim (identity key, `pq_key_hash`, device id) on Carol's first message:
    // the claim names a held, accepted contact, and nothing authenticates it.
    let claim =
        Envelope::decode(&send(&bob, &mut alice, b"to read the claim").await.unwrap()).unwrap();
    let mut forged =
        Envelope::decode(&send(&carol, &mut alice, b"from Carol").await.unwrap()).unwrap();
    forged.sender_identity = claim.sender_identity;
    forged.sender_claim = claim.sender_claim;
    forged.sender_device = claim.sender_device;
    alice.restart();
    let lists = Lists::of(&bob);
    lists.serve(&carol, carol.device_list.clone());
    let mut receiver = receiver_over(
        &alice,
        (Vec::new(), vec![forged.encode()]),
        Some(Box::new(Contacts::over(&lists))),
    );

    let outcomes = drain(&mut receiver).await;

    assert!(outcomes.is_empty(), "the forged message does not open");
    assert_eq!(lists.asked(), 0, "a claim triggers no fetch");
}

#[tokio::test]
async fn a_blob_that_does_not_decrypt_makes_no_receive_fetch() {
    let (mut alice, bob) = alice_holds_bob().await;
    let mut tampered = send(&bob, &mut alice, b"tampered").await.unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    alice.restart();
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![tampered], &lists).await;

    assert!(outcomes.is_empty(), "it does not open");
    assert_eq!(
        lists.asked(),
        0,
        "the claim names Bob; nothing authenticated it"
    );
}

#[tokio::test]
async fn a_message_request_sender_makes_no_receive_fetch() {
    let mut alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    with_mailbox(&alice, b"public");
    let first = send(&bob, &mut alice, b"a first message").await.unwrap();
    assert!(open(&alice, &first).is_ok(), "stored as a message request");
    alice.restart();
    let later = send(&bob, &mut alice, b"a later message").await.unwrap();
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![later], &lists).await;

    let bob_id = crate::identifiers::AccountId::from_crypto(bob.account_id());
    assert!(
        matches!(&outcomes[0], InboxOutcome::MessageRequest { account } if *account == bob_id),
        "Bob is no accepted correspondent"
    );
    let kept = alice.profile.message_request_texts(&bob_id).unwrap();
    let texts: Vec<_> = kept
        .texts()
        .iter()
        .map(crate::messenger::MessageRequestText::text)
        .collect();
    assert_eq!(texts, [&b"a first message"[..], b"a later message"]);
    assert_eq!(lists.asked(), 0);
}

#[tokio::test]
async fn a_control_message_makes_no_receive_fetch() {
    let (mut alice, bob) = alice_holds_bob().await;
    may_grant(&bob, &alice);
    let sealed = grant_only(&bob, &mut alice).await.unwrap();
    alice.restart();
    let lists = Lists::of(&bob);

    let outcomes = read(&alice, vec![sealed], &lists).await;

    assert_eq!(lists.asked(), 0, "nothing is shown, so no sender is named");
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, InboxOutcome::Control))
    );
}

// Receivers that ask for no fetch.

#[tokio::test]
async fn a_receiver_without_a_directory_opens_a_held_contact_unnamed_with_one_open() {
    let (mut alice, bob) = alice_holds_bob().await;
    let message = send(&bob, &mut alice, b"no directory").await.unwrap();
    alice.restart();
    let mut receiver = receiver_over(&alice, (vec![message], Vec::new()), None);

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(
        is_unnamed(&outcomes[0], b"no directory"),
        "opened, never held back"
    );
}

#[tokio::test]
async fn a_directory_that_fetches_no_contact_list_opens_a_held_contact_unnamed_with_one_open() {
    let (mut alice, bob) = alice_holds_bob().await;
    let message = send(&bob, &mut alice, b"no learner").await.unwrap();
    alice.restart();
    let mut receiver = receiver_over(
        &alice,
        (vec![message], Vec::new()),
        Some(Box::new(OwnListOnly)),
    );

    let outcomes = drain(&mut receiver).await;

    assert!(is_unnamed(&outcomes[0], b"no learner"));
}

#[tokio::test]
async fn a_profile_open_without_a_receiver_never_refuses_for_a_list() {
    let (mut alice, bob) = alice_holds_bob().await;
    let established = send(&bob, &mut alice, b"established").await.unwrap();
    alice.restart();

    let shown = open(&alice, &established).unwrap();

    assert!(is_unconfirmed_with(&shown, b"established"));
}

// What the first open leaves, and what the second does.

#[tokio::test]
async fn the_deferred_open_leaves_ratchet_history_and_seen_ids_unchanged() {
    let (mut alice, mut bob) = alice_holds_bob().await;
    let message = send_id(&bob, &mut alice, b"deferred", id(7)).await;
    alice.restart();
    let row = alice.row_for(&bob).unwrap();
    let history = alice
        .profile
        .database
        .names_with_prefix("history.")
        .unwrap();
    let seen = seen_names(&alice);
    let mut asking = alice.profile.inbox(clock()).asking_for_contact_lists();

    let deferred = asking.read(&alice.account, &message);

    assert!(
        matches!(deferred, Err(ReceiveError::ContactListDue)),
        "{deferred:?}"
    );
    assert_eq!(
        asking.take_list_due(),
        Some(bob.account_id()),
        "it names the account that opened"
    );
    assert_eq!(
        alice.row_for(&bob).unwrap(),
        row,
        "the ratchet record is unchanged"
    );
    assert_eq!(
        alice
            .profile
            .database
            .names_with_prefix("history.")
            .unwrap(),
        history,
        "no history row"
    );
    assert_eq!(seen_names(&alice), seen, "no seen id");
    assert!(entry(&alice, &bob, &id(7)).is_none());
    // The second open, after the fetch: the same blob opens, named, and is stored.
    let bob_id = bob.account_id();
    assert!(alice.profile.try_first_receive_list_fetch(&bob_id));
    alice
        .profile
        .learn_contact_list(&mut bob.served, &bob_id)
        .await
        .unwrap();
    let opened = asking.read(&alice.account, &message).unwrap();
    assert_eq!(opened.confirmed_sender(), Some(&bob.remote()));
    assert_ne!(
        alice.row_for(&bob).unwrap(),
        row,
        "the second open stored the step"
    );
    assert!(entry(&alice, &bob, &id(7)).is_some());
}

#[tokio::test]
async fn a_copy_of_a_text_shown_before_is_refused_as_shown_and_waits_for_no_list() {
    let (mut alice, bob) = alice_holds_bob().await;
    let copy = send_id(&bob, &mut alice, b"twice", id(9)).await;
    let again = send_id(&bob, &mut alice, b"twice", id(9)).await;
    alice.restart();
    let mut asking = alice.profile.inbox(clock()).asking_for_contact_lists();
    assert!(matches!(
        asking.read(&alice.account, &copy),
        Err(ReceiveError::ContactListDue)
    ));
    assert!(
        alice
            .profile
            .try_first_receive_list_fetch(&bob.account_id())
    );
    let shown = asking.read(&alice.account, &copy).unwrap();
    assert!(is_unconfirmed_with(&shown, b"twice"));
    drop(asking);
    alice.restart();
    let mut asking = alice.profile.inbox(clock()).asking_for_contact_lists();

    let second = asking.read(&alice.account, &again);

    assert!(
        matches!(second, Err(ReceiveError::AlreadyShown)),
        "a text shown before is not held back for a list: {second:?}"
    );
    assert_eq!(asking.take_list_due(), None);
}

#[tokio::test]
async fn a_first_message_deferred_for_a_list_stores_nothing_and_asks_once() {
    let mut alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    alice
        .profile
        .accept_contact_crypto(&bob.account_id(), &bob.identity_doc, &bob.device_list)
        .unwrap();
    may_grant(&alice, &bob);
    alice.restart();
    let first = send(&bob, &mut alice, b"first").await.unwrap();
    let before = stored(&alice);
    let mut asking = alice.profile.inbox(clock()).asking_for_contact_lists();

    let deferred = asking.read(&alice.account, &first);

    assert!(
        matches!(deferred, Err(ReceiveError::ContactListDue)),
        "{deferred:?}"
    );
    assert_eq!(
        stored(&alice),
        before,
        "no session, no seen base key, no history row, no spent prekey was stored"
    );
    assert!(
        alice
            .profile
            .try_first_receive_list_fetch(&bob.account_id())
    );
    let opened = asking.read(&alice.account, &first).unwrap();
    assert!(
        is_unconfirmed_with(&opened, b"first"),
        "no list was fetched, so no sender"
    );
}

/// Every record of the profile of `party`, by name.
fn stored(party: &Party) -> Vec<(String, Vec<u8>)> {
    let database = &party.profile.database;
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().map(|bytes| bytes.to_vec());
            (name, value.unwrap_or_default())
        })
        .collect()
}

// The residual and the revocation.

#[tokio::test]
async fn a_restored_profile_refuses_a_message_of_a_revoked_device_after_the_receive_fetch() {
    let (alice, bob, from_the_thief, revoking) = restored_with_a_thief(2).await;
    may_grant(&alice, &bob);
    let lists = Lists::of(&bob);
    lists.serve(&bob, revoking);

    let outcomes = read(&alice, from_the_thief, &lists).await;

    assert!(
        outcomes.is_empty(),
        "the served list names no device of Bob: both are refused"
    );
    assert_eq!(lists.asked(), 1, "one fetch for the contact");
}

#[tokio::test]
async fn a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_by_the_receive_fetch()
{
    let (mut alice, bob, from_the_thief, revoking) = restored_with_a_thief(2).await;
    may_grant(&alice, &bob);
    let lists = Lists::of(&bob);

    let shown = read(&alice, vec![from_the_thief[0].clone()], &lists).await;

    assert!(
        is_named(&shown[0], b"from the revoked device", &bob),
        "the residual: the stale list confirmed the revoked device"
    );
    lists.serve(&bob, revoking);
    alice.restart();
    let after_the_reopen = read(&alice, vec![from_the_thief[1].clone()], &lists).await;
    assert!(
        after_the_reopen.is_empty(),
        "the node serves the revocation: refused"
    );
}
