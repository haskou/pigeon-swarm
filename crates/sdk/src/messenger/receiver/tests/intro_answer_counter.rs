// SPDX-License-Identifier: AGPL-3.0-only
//! Counterexamples to the grant-only answer to an accepted correspondent's
//! message from the intro queue (spec section 4.5.5, way 2, third bullet;
//! section 4.5.8, "A contact that lost its grant", bound B1): the bypass shapes.
//!
//! Each test is a way the answer could be sent more often than B1 allows, or for
//! a blob that must not get one: a second receiver of the same profile open, a
//! blob read through the own mailbox by `take_grants_from_mailbox`, a token an
//! earlier open left behind (what keeps a blob the linking state takes, rule A1,
//! from being answered), two devices that both answer by intro answering each
//! other's grant-only messages, and a delivery every node refuses. Every test
//! has its control: the same scene with the one difference that makes an answer
//! due, so a test cannot pass because nothing is ever answered.
//!
//! Real profiles of real accounts, real signed records and real libsignal
//! sessions. The production receiver ([`Receiver::over`]) and the production
//! open run; only the nodes are stand-ins, which keep the queues, count every
//! `Put` and intro send and answer them as the scene says.

use crate::identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId};
use crate::profile::environment::ProfileEnvironment;
use crate::size_class::SizeClass as SdkSizeClass;
use std::{
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    payload::BlobSource,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, test_support::first_batch},
};
use pigeon_crypto::{
    account::AccountId, clock::Clock, device::DeviceId,
    identity_records::device_list::RemoteDevice, mailbox_write_proof::PutSigner, mothers,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_id::MailboxId,
    mailbox_v1::{ErrorCode, IntroBlobNames},
};

use super::doubles::{NamedConnection, Node, OwnConnection};
use crate::test_network::network;
use crate::{
    directory::DirectoryClient,
    error::{IntroSendError, TransportError},
    faulty::{FaultPlan, Faulty, Op},
    identity::AccountCreation,
    linking::InboxOutcome,
    mailbox_vault::MailboxVault as _,
    messenger::{
        Opens, ProfileOpens, Receiver,
        pacing::OutboxPacing,
        receiver::{ReceiverParts, Renewal},
    },
    port::{IntroNode, IntroSigner, OutboundNode, OwnIntroQueue, PutPermit, SendPermit},
    profile::{
        Profile, ReceiveError, Received, ReceiverDirectory, Replies,
        devices::grants::gate::IntroAnswer,
    },
    scripted::MemoryDirectory,
    test_support::signing,
};

const PASSWORD: &str = "intro answer counterexample password";

/// A fixed time inside the validity of every record the tests sign.
struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

fn public() -> NetworkId {
    network(b"public")
}

/// What a node serves about a peer to whoever writes to it first: its records,
/// its bundle and its one-time prekeys.
type Published = DirectoryClient<MemoryDirectory>;

/// A real profile of the one device of an account, with its published records
/// and a mailbox in the network `public`.
struct Peer {
    directory: tempfile::TempDir,
    seed: &'static [u8; 64],
    profile: Profile,
    account: Account,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

/// The peer of `seed` and what a node publishes about it.
async fn peer(seed: &'static [u8; 64]) -> (Peer, Published) {
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_as_device_in(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        seed,
        SdkDeviceId::from_crypto(DeviceId::new(1).unwrap()),
        &ProfileEnvironment::for_open(),
    )
    .unwrap();
    let account = profile.account(seed).unwrap();
    let key = profile.device_key_for_test();
    let mut published = DirectoryClient::new(MemoryDirectory::default());
    let mut records = signing::first_records(
        &account,
        key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let batch = first_batch(
        &account.batch_signer(key).unwrap(),
        &mut records.private_prekeys,
        &published.node_peer_id(),
        FIRST_VERSION,
        PublicationRoom::check(0, 3).unwrap(),
    )
    .unwrap();
    profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
    let account_id = account.account_id().unwrap();
    profile
        .keep_published_records(&account_id, &records.identity_doc, &records.device_list)
        .unwrap();
    profile
        .create(&SdkNetworkId::from_proto(public()), &SystemClock)
        .unwrap();
    crate::profile::test_mailboxes::register_at_the_test_node(&profile, &public());
    profile
        .keep_created_records(
            &account_id,
            &records.identity_doc,
            &records.device_list,
            &AccountCreation::for_tests(),
        )
        .unwrap();
    let (identity_doc, device_list) = (records.identity_doc.clone(), records.device_list.clone());
    let permit = || SendPermit::for_test();
    published
        .publish_record_proto(RecordKind::IdentityDoc, records.identity_doc, permit())
        .await
        .unwrap();
    published
        .publish_record_proto(RecordKind::DeviceList, records.device_list, permit())
        .await
        .unwrap();
    published
        .publish_bundle(records.device_bundle, permit())
        .await
        .unwrap();
    published.publish_prekeys(batch, permit()).await.unwrap();
    let peer = Peer {
        directory,
        seed,
        profile,
        account,
        identity_doc,
        device_list,
    };
    (peer, published)
}

impl Peer {
    fn id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// This peer's device as a contact sees it.
    fn remote(&self) -> RemoteDevice {
        self.profile
            .published_records_crypto(&self.id())
            .unwrap()
            .unwrap()
            .device_list_crypto()
            .active_device(self.account.device_id())
            .unwrap()
    }

    /// A second open of this peer's profile file, as a restart or another
    /// process makes: bound B1 starts empty there, and the inbox is opened at the test node.
    fn other_open(&self) -> Profile {
        let path = self.directory.path().join("profile.db");
        let profile = Profile::sharing_the_file(|| {
            Profile::open_or_create(&path, PASSWORD.as_bytes(), self.seed)
        })
        .unwrap();
        profile.note_reading_node(&public(), crate::test_profile_net::ADDRESS_ONE);
        profile
    }

    /// Stores the records that `peer` published when this peer holds none of its account: a send
    /// of the product stores the contact before it seals.
    fn holds_the_contact(&self, peer: &Self) {
        self.profile
            .hold_contact_for_a_test(&peer.id(), &peer.identity_doc, &peer.device_list);
    }

    /// `self` seals `text` for the device of `to` in class `class`; `to_them` is
    /// what a node publishes about `to`.
    async fn writes(
        &self,
        to: &Peer,
        to_them: &mut Published,
        text: &[u8],
        class: SdkSizeClass,
    ) -> Vec<u8> {
        self.holds_the_contact(to);
        let handle = self.profile.device_account().unwrap();
        self.profile
            .seal_for_device(
                &handle,
                to_them,
                &to.id(),
                SdkDeviceId::from_crypto(to.account.device_id()),
                text,
                crate::test_network::SENT_MS,
                &self.profile.use_for_tests(b"public"),
                class,
                clock(),
                None,
            )
            .await
            .unwrap()
    }

    /// `self` writes `text` for the device of `to` into the intro queue that
    /// `node` holds.
    async fn writes_to_intro_queue(
        &self,
        to: &Peer,
        to_them: &mut Published,
        node: &Node,
        text: &[u8],
    ) {
        let blob = self
            .writes(to, to_them, text, SdkSizeClass::IntroQueue)
            .await;
        node.put(BlobSource::IntroQueue, blob);
    }
}

/// The class N directory connection of a receiver: it serves the records of one
/// peer, and no bundle; the plan counts every request.
type RecordsOf = Faulty<MemoryDirectory>;

/// The records of `of` as a node serves them, and the count of what was asked.
async fn records_of(of: &Peer) -> (RecordsOf, FaultPlan) {
    let mut served = DirectoryClient::new(MemoryDirectory::default());
    for (kind, record) in [
        (RecordKind::IdentityDoc, of.identity_doc.clone()),
        (RecordKind::DeviceList, of.device_list.clone()),
    ] {
        served
            .publish_record_proto(kind, record, SendPermit::for_test())
            .await
            .unwrap();
    }
    let plan = FaultPlan::default();
    (Faulty::new(served.into_node(), plan.clone()), plan)
}

/// What the class N connection of a receiver sent, and how the node answers.
#[derive(Default)]
struct Wire {
    puts: Vec<Vec<u8>>,
    intros: Vec<Vec<u8>>,
    puts_denied: bool,
    intros_refused: bool,
}

/// The sends of one device's class N connection, shared with the test.
#[derive(Clone, Default)]
struct Sends(Arc<Mutex<Wire>>);

impl Sends {
    /// A node where every `Put` is `DENIED` (the mailbox is not there, or the
    /// grant is stale) and every intro send is stored.
    fn denying_puts() -> Self {
        let sends = Self::default();
        sends.wire().puts_denied = true;
        sends
    }

    /// A node that stores nothing: every `Put` is `DENIED` and every intro
    /// ticket refused.
    fn refusing_everything() -> Self {
        let sends = Self::denying_puts();
        sends.wire().intros_refused = true;
        sends
    }

    fn wire(&self) -> MutexGuard<'_, Wire> {
        self.0.lock().unwrap()
    }

    /// How many `Put`s and intro sends reached the node, stored or not.
    fn counts(&self) -> (usize, usize) {
        let wire = self.wire();
        (wire.puts.len(), wire.intros.len())
    }

    /// The last blob sent to an intro queue.
    fn last_intro(&self) -> Vec<u8> {
        self.wire().intros.last().unwrap().clone()
    }
}

/// The class N connection of a receiver: it reads the intro queue of `named`
/// and sends through [`Sends`].
///
/// Stays a hand double: its `Put`s and intro sends are refused as `Sends` says
/// and its queue is the one of `named`, which `MeshOutbound` answers by call
/// order and holds as a fixed list.
struct Outbound {
    named: NamedConnection,
    sends: Sends,
}

impl OutboundNode for Outbound {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mut wire = self.sends.wire();
        wire.puts.push(blob);
        ready(if wire.puts_denied {
            Err(TransportError::Rejected(ErrorCode::Denied))
        } else {
            Ok(())
        })
    }
}

impl IntroNode for Outbound {
    fn send_intro(
        &mut self,
        _device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        let mut wire = self.sends.wire();
        wire.intros.push(blob);
        ready(if wire.intros_refused {
            Err(IntroSendError::TicketRefused)
        } else {
            Ok(())
        })
    }

    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.named.read_own_intro(own, signer)
    }

    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.named.confirm_own_intro(own, names, signer)
    }
}

/// The production receiver of `owner` over the queues of `node`: its open is
/// the profile's inbox, its class N connection sends through `sends`, and its
/// directory connection serves `directory`.
fn receiver_of<'p>(
    owner: &'p Profile,
    node: &Node,
    sends: &Sends,
    directory: RecordsOf,
) -> Receiver<'p, OwnConnection, Outbound> {
    let mailbox = owner
        .load(&SdkNetworkId::from_proto(public()))
        .unwrap()
        .unwrap();
    let directory: Box<dyn ReceiverDirectory + 'p> = Box::new(DirectoryClient::new(directory));
    Receiver::over(ReceiverParts {
        profile: owner,
        account: Arc::new(owner.device_account().unwrap()),
        clock: clock(),
        mailbox_node: OwnConnection(node.clone()),
        intro_node: Outbound {
            named: NamedConnection(node.clone()),
            sends: sends.clone(),
        },
        used: owner.use_for_tests(b"public"),
        mailbox,
        directory: Some(directory),
        intro_renewal: Renewal::none(),
        directory_renewal: Renewal::none(),
        named_node: String::new(),
        pacing: Arc::new(OutboxPacing::new()),
        class_u_node: None,
        closing: crate::closing::Closing::never(),
    })
}

/// The poll gave a message to show: the blob opened.
fn is_message(polled: Option<&InboxOutcome>) -> bool {
    matches!(
        polled,
        Some(
            InboxOutcome::Message(..)
                | InboxOutcome::UnconfirmedMessage(_)
                | InboxOutcome::MessageRequest { .. }
        )
    )
}

/// Alice and Bob, and what a node publishes about Bob, the one written to.
struct Pair {
    alice: Peer,
    bob: Peer,
    to_bob: Published,
}

/// Bob holds Alice's contact, has accepted her and has fetched her list in
/// this open. Alice has not accepted Bob: her messages carry no grant, so
/// Bob's answers go to her intro queue.
async fn bob_accepted_alice() -> Pair {
    let (alice, _to_alice) = peer(mothers::provisioning_a()).await;
    let (bob, to_bob) = peer(mothers::provisioning_b()).await;
    let contact = bob
        .profile
        .accept_contact_crypto(&alice.id(), &alice.identity_doc, &alice.device_list)
        .unwrap();
    bob.profile.add_correspondent_crypto(&alice.id()).unwrap();
    bob.profile.note_lists_fetched_for_a_test(&contact);
    Pair { alice, bob, to_bob }
}

// Bound B1 belongs to the profile open, not to a receiver.

#[tokio::test]
async fn a_second_receiver_of_the_same_open_does_not_answer_a_device_the_first_one_answered() {
    let Pair {
        alice,
        bob,
        mut to_bob,
    } = bob_accepted_alice().await;
    let (node, sends) = (Node::default(), Sends::default());
    let first = alice
        .writes(&bob, &mut to_bob, b"first", SdkSizeClass::IntroQueue)
        .await;
    node.put(BlobSource::IntroQueue, first);
    let mut receiver = receiver_of(&bob.profile, &node, &sends, records_of(&alice).await.0);
    let opened = receiver.poll().await.unwrap();
    drop(receiver);
    assert!(is_message(opened.as_ref()), "the first message opens");
    assert_eq!(
        sends.counts(),
        (0, 1),
        "the control: the first receiver answers Alice's device, by her intro queue"
    );
    node.drop_oldest(BlobSource::IntroQueue);
    let second = alice
        .writes(&bob, &mut to_bob, b"second", SdkSizeClass::IntroQueue)
        .await;
    node.put(BlobSource::IntroQueue, second);

    let mut again = receiver_of(&bob.profile, &node, &sends, records_of(&alice).await.0);
    let reopened = again.poll().await.unwrap();
    drop(again);

    assert!(is_message(reopened.as_ref()), "the second message opens");
    assert_eq!(
        sends.counts(),
        (0, 1),
        "a second receiver of the same open answers the same device, network and version no more"
    );
    node.drop_oldest(BlobSource::IntroQueue);
    let third = alice
        .writes(&bob, &mut to_bob, b"third", SdkSizeClass::IntroQueue)
        .await;
    node.put(BlobSource::IntroQueue, third);
    let other_open = bob.other_open();
    let mut after_restart = receiver_of(&other_open, &node, &sends, records_of(&alice).await.0);
    let restarted = after_restart.poll().await.unwrap();
    assert!(is_message(restarted.as_ref()), "the third message opens");
    assert_eq!(
        sends.counts(),
        (0, 2),
        "the control: bound B1 lives for one open, so another open answers the device again"
    );
}

// A blob read from the own mailbox, `take_grants_from_mailbox` included.

#[tokio::test]
async fn a_message_read_by_take_grants_from_mailbox_is_never_answered() {
    let Pair {
        alice,
        bob,
        mut to_bob,
    } = bob_accepted_alice().await;
    let (node, sends) = (Node::default(), Sends::default());
    let in_the_mailbox = alice
        .writes(
            &bob,
            &mut to_bob,
            b"by the mailbox",
            SdkSizeClass::MailboxPut,
        )
        .await;
    node.put(BlobSource::Mailbox, in_the_mailbox);
    let mut receiver = receiver_of(&bob.profile, &node, &sends, records_of(&alice).await.0);

    receiver.take_grants_from_mailbox().await.unwrap();
    let parked = receiver.poll().await.unwrap();

    assert!(
        is_message(parked.as_ref()),
        "the message opened in take_grants_from_mailbox and waited for this poll"
    );
    assert_eq!(
        sends.counts(),
        (0, 0),
        "a message of an accepted correspondent read from the own mailbox gets no answer"
    );
    let in_the_intro_queue = alice
        .writes(
            &bob,
            &mut to_bob,
            b"by the intro queue",
            SdkSizeClass::IntroQueue,
        )
        .await;
    node.put(BlobSource::IntroQueue, in_the_intro_queue);
    let next = receiver.poll().await.unwrap();
    assert!(is_message(next.as_ref()), "the next message opens");
    assert_eq!(
        sends.counts(),
        (0, 1),
        "the control: the same device's next message, from the intro queue, is answered"
    );
}

// A token an open left behind is never spent on a later blob (what keeps a
// blob the linking state routes, rule A1, from being answered: the receiver
// never gives it to the handler, so only a token left by an earlier open could
// answer it).

/// When [`LeavesAToken`] leaves its token for Alice's device.
#[derive(Clone, Copy)]
enum Leaves {
    /// After an open that failed: the receiver must throw it away.
    AfterAFailedOpen,
    /// After an open that worked: the control, the receiver answers it.
    AfterAnOpenedBlob,
}

/// The production open of Bob's profile, and a token of the answer to Alice's
/// device that this handler leaves behind at the moment `leaves` names, the
/// way a handler that made the token before its open failed would.
struct LeavesAToken<'profile> {
    inner: ProfileOpens<'profile>,
    alice: RemoteDevice,
    leaves: Leaves,
    left: Option<IntroAnswer>,
}

impl Opens for LeavesAToken<'_> {
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        let opened = self.inner.open(account, blob, source);
        let now = match self.leaves {
            Leaves::AfterAFailedOpen => opened.is_err(),
            Leaves::AfterAnOpenedBlob => opened.is_ok(),
        };
        if now {
            self.left = Some(IntroAnswer::for_a_test(self.alice));
        }
        opened
    }

    fn take_replies(&mut self) -> Replies {
        let mut replies = self.inner.take_replies();
        replies.answer = replies.answer.or_else(|| self.left.take());
        replies
    }
}

/// Bob opened Alice's first message outside any receiver (so nothing answered
/// her yet); his intro queue then holds a stranger's first message, after a
/// blob that does not open when `garbage_first`. One poll with a handler that leaves a token as `leaves`
/// says: whether it gave a message, and what Bob's class N connection sent.
async fn poll_leaving_a_token(leaves: Leaves, garbage_first: bool) -> (bool, Sends) {
    let Pair {
        alice,
        bob,
        mut to_bob,
    } = bob_accepted_alice().await;
    let first = alice
        .writes(&bob, &mut to_bob, b"first", SdkSizeClass::IntroQueue)
        .await;
    let mut direct = ProfileOpens::new(bob.profile.inbox(clock()));
    direct
        .open(&bob.account, &first, BlobSource::IntroQueue)
        .unwrap();
    assert!(
        direct.take_replies().answer.is_some(),
        "the open made the token; it is dropped here, so nothing answered Alice"
    );
    let (carol, _to_carol) = peer(mothers::provisioning_c()).await;
    let from_stranger = carol
        .writes(
            &bob,
            &mut to_bob,
            b"a message request",
            SdkSizeClass::IntroQueue,
        )
        .await;
    let (node, sends) = (Node::default(), Sends::default());
    if garbage_first {
        node.put(BlobSource::IntroQueue, vec![0x5a; 512]);
    }
    node.put(BlobSource::IntroQueue, from_stranger);
    let opens = LeavesAToken {
        inner: ProfileOpens::new(bob.profile.inbox(clock())),
        alice: alice.remote(),
        leaves,
        left: None,
    };
    let mailbox = bob
        .profile
        .load(&SdkNetworkId::from_proto(public()))
        .unwrap()
        .unwrap();
    let mut receiver = Receiver::from_parts(
        &bob.profile,
        Arc::new(bob.profile.device_account().unwrap()),
        OwnConnection(node.clone()),
        Outbound {
            named: NamedConnection(node.clone()),
            sends: sends.clone(),
        },
        Box::new(opens),
        mailbox,
        bob.profile.linking().clone(),
    )
    .with_clock(clock())
    .with_directory(Box::new(DirectoryClient::new(records_of(&alice).await.0)));

    let polled = receiver.poll().await.unwrap();

    (is_message(polled.as_ref()), sends)
}

#[tokio::test]
async fn a_token_left_by_a_failed_open_is_never_spent_on_the_next_blob() {
    let (control_polled, control) = poll_leaving_a_token(Leaves::AfterAnOpenedBlob, false).await;
    let (polled, sends) = poll_leaving_a_token(Leaves::AfterAFailedOpen, true).await;

    assert!(control_polled, "the control: the request opens");
    assert_eq!(
        control.counts(),
        (0, 1),
        "the control: a token taken after an opened blob of the intro queue is answered"
    );
    assert!(
        polled,
        "the garbage was skipped and the request opened in the same poll"
    );
    assert_eq!(
        sends.counts(),
        (0, 0),
        "the token the failed open left was thrown away, not spent on the request"
    );
}

// Two devices that answer each other: each grant-only answer goes to the intro
// queue only (never by `Put`, ADR 0021 section 2.16), so it is a message from
// the other's intro queue. B1 answers each key once, and the exchange ends.

#[tokio::test]
async fn a_control_message_from_the_intro_queue_is_answered_at_most_once_per_key_and_the_exchange_ends()
 {
    let (alice, mut to_alice) = peer(mothers::provisioning_a()).await;
    let (bob, _to_bob) = peer(mothers::provisioning_b()).await;
    bob.profile.add_correspondent_crypto(&alice.id()).unwrap();
    alice.profile.add_correspondent_crypto(&bob.id()).unwrap();
    let alice_side = (Node::default(), Sends::denying_puts());
    let bob_side = (Node::default(), Sends::denying_puts());
    bob.writes_to_intro_queue(&alice, &mut to_alice, &alice_side.0, b"hello alice")
        .await;
    let mut alice_receiver = receiver_of(
        &alice.profile,
        &alice_side.0,
        &alice_side.1,
        records_of(&bob).await.0,
    );
    let opened = alice_receiver.poll().await.unwrap();
    assert!(is_message(opened.as_ref()), "Bob's message opens");
    assert_eq!(
        alice.profile.received_grants().unwrap().len(),
        1,
        "Alice keeps Bob's grant once R3 confirmed his record"
    );
    assert_eq!(
        alice_side.1.counts(),
        (0, 1),
        "Alice answers Bob with one intro and no Put, though she holds his grant"
    );
    bob_side
        .0
        .put(BlobSource::IntroQueue, alice_side.1.last_intro());
    let mut bob_receiver = receiver_of(
        &bob.profile,
        &bob_side.0,
        &bob_side.1,
        records_of(&alice).await.0,
    );

    let control = bob_receiver.poll().await.unwrap();

    assert!(
        matches!(control, Some(InboxOutcome::Control)),
        "Alice's answer opens as a control message"
    );
    assert_eq!(
        bob_side.1.counts(),
        (0, 1),
        "the control: Bob answers a control message from his intro queue once"
    );
    alice_side
        .0
        .put(BlobSource::IntroQueue, bob_side.1.last_intro());
    let answer = alice_receiver.poll().await.unwrap();
    assert!(
        matches!(answer, Some(InboxOutcome::Control)),
        "Bob's answer opens as a control message"
    );
    assert_eq!(
        alice_side.1.counts(),
        (0, 1),
        "Alice answered Bob's device in this open: she answers nothing, the exchange ends"
    );
    drop(alice_receiver);
    alice_side.0.drop_oldest(BlobSource::IntroQueue);
    bob.writes_to_intro_queue(&alice, &mut to_alice, &alice_side.0, b"are you there")
        .await;
    let alice_reopened = alice.other_open();
    let mut reopened = receiver_of(
        &alice_reopened,
        &alice_side.0,
        &alice_side.1,
        records_of(&bob).await.0,
    );
    let opened_again = reopened.poll().await.unwrap();
    assert!(
        is_message(opened_again.as_ref()),
        "Bob's next message opens"
    );
    assert_eq!(
        alice_side.1.counts(),
        (0, 2),
        "another open of Alice answers Bob again: a second control for Bob's same key"
    );
    bob_side
        .0
        .put(BlobSource::IntroQueue, alice_side.1.last_intro());

    let second_control = bob_receiver.poll().await.unwrap();

    assert!(
        matches!(second_control, Some(InboxOutcome::Control)),
        "Alice's second answer opens as a control message"
    );
    assert_eq!(
        bob_side.1.counts(),
        (0, 1),
        "Bob answers no second control message of the same device, network and version in one open"
    );
}

// Across opens B1 is empty again, so the held grant ends the exchange: a control
// message whose grant this device already holds at that version brought nothing
// new and gets no answer, in any open. A message with text is still answered.

#[tokio::test]
async fn a_later_open_does_not_answer_a_leftover_control_whose_grant_it_holds() {
    let (alice, mut to_alice) = peer(mothers::provisioning_a()).await;
    let (bob, _to_bob) = peer(mothers::provisioning_b()).await;
    bob.profile.add_correspondent_crypto(&alice.id()).unwrap();
    alice.profile.add_correspondent_crypto(&bob.id()).unwrap();
    let alice_side = (Node::default(), Sends::default());
    let bob_side = (Node::default(), Sends::default());
    bob.writes_to_intro_queue(&alice, &mut to_alice, &alice_side.0, b"hello alice")
        .await;
    let mut first_open = receiver_of(
        &alice.profile,
        &alice_side.0,
        &alice_side.1,
        records_of(&bob).await.0,
    );
    let opened = first_open.poll().await.unwrap();
    drop(first_open);
    assert!(is_message(opened.as_ref()), "Bob's message opens");
    assert_eq!(
        alice.profile.received_grants().unwrap().len(),
        1,
        "Alice keeps the grant Bob's message carried"
    );
    assert_eq!(
        alice_side.1.counts(),
        (0, 1),
        "the control: open 1 of Alice answers Bob's message by his intro queue"
    );
    alice_side.0.drop_oldest(BlobSource::IntroQueue);
    bob_side
        .0
        .put(BlobSource::IntroQueue, alice_side.1.last_intro());
    let mut bob_receiver = receiver_of(
        &bob.profile,
        &bob_side.0,
        &bob_side.1,
        records_of(&alice).await.0,
    );
    let control = bob_receiver.poll().await.unwrap();
    assert!(
        matches!(control, Some(InboxOutcome::Control)),
        "Alice's answer opens as a control message"
    );
    assert_eq!(
        bob_side.1.counts(),
        (0, 1),
        "the control: Bob held no grant of Alice, so her answer brought one and he answers it"
    );
    alice_side
        .0
        .put(BlobSource::IntroQueue, bob_side.1.last_intro());
    let alice_reopened = alice.other_open();
    let mut later_open = receiver_of(
        &alice_reopened,
        &alice_side.0,
        &alice_side.1,
        records_of(&bob).await.0,
    );

    let leftover = later_open.poll().await.unwrap();

    assert!(
        matches!(leftover, Some(InboxOutcome::Control)),
        "Bob's answer opens as a control message in a later open of Alice"
    );
    assert_eq!(
        alice_side.1.counts(),
        (0, 1),
        "a later open of Alice holds the grant Bob's control carries at its version: \
         no answer, the exchange ends across opens"
    );
    alice_side.0.drop_oldest(BlobSource::IntroQueue);
    bob.writes_to_intro_queue(&alice, &mut to_alice, &alice_side.0, b"are you there")
        .await;
    let next = later_open.poll().await.unwrap();
    assert!(is_message(next.as_ref()), "Bob's next message opens");
    assert_eq!(
        alice_side.1.counts(),
        (0, 2),
        "the control: a message with text from the intro queue is still answered in that open"
    );
}

// The answer goes to the own named node, which may not hold the peer's mailbox
// or intro queue: a delivery no node stores leaves the device to the fan-out,
// and no later intro message of the open is answered.

#[tokio::test]
async fn a_delivery_no_node_stores_is_tried_once_and_leaves_the_device_to_the_fan_out() {
    let Pair {
        alice,
        bob,
        mut to_bob,
    } = bob_accepted_alice().await;
    // Alice accepts Bob too: her messages carry her grant, and still Bob's
    // answer never tries a `Put` (ADR 0021 section 2.16).
    alice.profile.add_correspondent_crypto(&bob.id()).unwrap();
    let (node, sends) = (Node::default(), Sends::refusing_everything());
    let (directory, asked) = records_of(&alice).await;
    let mut receiver = receiver_of(&bob.profile, &node, &sends, directory);
    let mut tries = Vec::new();
    for text in [&b"one"[..], &b"two"[..], &b"three"[..], &b"four"[..]] {
        if tries.len() == 2 {
            sends.wire().intros_refused = false;
        }
        let blob = alice
            .writes(&bob, &mut to_bob, text, SdkSizeClass::IntroQueue)
            .await;
        node.put(BlobSource::IntroQueue, blob);
        let polled = receiver.poll().await.unwrap();
        assert!(is_message(polled.as_ref()), "message {tries:?} opens");
        tries.push(sends.counts());
    }

    assert_eq!(
        bob.profile.received_grants().unwrap().len(),
        1,
        "Bob holds Alice's grant, and no answer puts with it"
    );
    assert_eq!(
        tries,
        [(0, 1); 4],
        "no Put and one intro, also once the node would take the answer"
    );
    let record = bob.profile.stored_fanout(alice.id().as_bytes()).unwrap();
    assert!(record.is_some(), "Alice is still to be told");
    assert_eq!(
        asked.calls(Op::FetchBundle),
        0,
        "no answer fetched a bundle or spent a one-time prekey"
    );
}
