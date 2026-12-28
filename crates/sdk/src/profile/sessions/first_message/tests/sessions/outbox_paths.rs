// SPDX-License-Identifier: AGPL-3.0-only
//! The paths of the resend and of a send behind queued copies that `outbox_resend.rs` does not
//! reach: a card of another account, an account that is no contact, a send gate that keeps the
//! copies, a custodian that refuses for good, the retention of the finished records, the `Put`
//! of a queued copy with the recovery of a `DENIED`, and the route of a copy queued behind
//! another. The node is the mesh double; the keys, sessions and records are real.

use pigeon_core::outbox::state::CopyKind;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use pigeon_core::outbox::state::{
    DeliveryState as CoreState, DropReason, FailureReason, Round, Trigger,
};
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_crypto::{
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::outbox::{self, Route};

use super::{
    history::{OneNode, SharedDirectory, node_of},
    identity_change::{marks_a_change_of, verifies},
    outbox::smallest_device_cap,
    outbox_resend::{card_at, node_address, refusal, scene, texts_of},
    revoked_support::{learn, revoking_list},
    *,
};
use crate::{
    ContactCard, DeliveryState, DroppedReason, FailedReason, Messenger, NodeRoles, ResendReport,
    error::{IntroSendError, TransportError},
    identifiers::AccountId as SdkAccountId,
    messenger::Delivery,
    port::{DirectoryConnector, NodeConnector, OwnMailboxNode},
    profile::{CopyRoute, QueueCopy, SdkError, devices::grants::gate::GrantSource, duration_ms},
    test_network::fixed_peer_id,
};

/// The roles of the one node the scene's card names.
pub(super) fn roles() -> NodeRoles {
    NodeRoles::choose(&[node_address(1)]).unwrap()
}

/// A copy of `route` stored for `device` at `queued_at` the way a seal stores it.
fn plant_copy(owner: &Party, device: &RemoteDevice, route: CopyRoute, queued_at: u64) -> QueueCopy {
    let copy = QueueCopy::fresh(route);
    owner
        .profile
        .queue_copy_for_tests(device, &copy, &[7; 100], queued_at)
        .unwrap();
    copy
}

/// A copy that waits for a `Put` by the grant of the network `network`, queued now.
fn plant_put_copy(owner: &Party, peer: &Party, network: &[u8]) -> QueueCopy {
    let route = CopyRoute::Mailbox {
        network: network.to_vec(),
    };
    plant_copy(
        owner,
        &peer.remote(),
        route,
        owner.profile.outbox_now().unwrap(),
    )
}

/// A copy that waits for a `Put` by the grant of `public`, queued now.
pub(super) fn plant_mailbox_copy(owner: &Party, peer: &Party) -> QueueCopy {
    plant_put_copy(owner, peer, b"public")
}

/// A copy bound to the intro node 1, queued eight days ago: past the age limit of seven.
fn plant_stale_copy(owner: &Party, device: &RemoteDevice) -> QueueCopy {
    let route = CopyRoute::Intro {
        network: b"public".to_vec(),
        custodian: fixed_peer_id(1).to_bytes(),
    };
    plant_copy(
        owner,
        device,
        route,
        owner.profile.outbox_now().unwrap() - 8 * 24 * 3600,
    )
}

#[tokio::test]
async fn a_card_of_another_account_sends_nothing_and_leaves_the_copies_queued() {
    let (alice, bob, node) = scene(true).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap();
    let copy = sent.copies()[0];
    let account = SdkAccountId::from_crypto(bob.account_id());
    let another = ContactCard::new_crypto(&alice.account_id(), &[node_address(1)]).unwrap();
    let attempts = mesh.intro_attempts();

    let report = messenger
        .resend_queued(&mut inbox, &account, &another, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (0, 0, 0)
    );
    assert_eq!(report.to_send(), 1, "the copy of the account is still left");
    assert_eq!(
        mesh.intro_attempts(),
        attempts,
        "no node was asked with the card of another account"
    );
    assert_eq!(
        messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Queued)
    );
}

#[tokio::test]
async fn the_states_of_a_page_are_read_in_the_order_asked_by_the_messenger() {
    let (alice, bob, node) = scene(true).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let copy = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap()
        .copies()[0];
    let unknown = crate::messenger::MessageId::from_bytes([0xEE; 16]);

    let states = messenger
        .outbox_states(&[unknown, copy.id, unknown])
        .unwrap();

    let states: Vec<_> = states.into_iter().map(Result::unwrap).collect();
    assert_eq!(states, [None, Some(DeliveryState::Queued), None]);
}

#[tokio::test]
async fn the_states_of_a_page_are_read_in_the_order_asked_by_the_profile() {
    let (alice, bob, node) = scene(true).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let copy = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap()
        .copies()[0];
    let unknown = pigeon_core::outbox::MessageId::from_bytes([0xEE; 16]);

    let states = alice
        .profile
        .copy_states(&[copy.id.to_core(), unknown])
        .unwrap();

    let states: Vec<_> = states.into_iter().map(Result::unwrap).collect();
    assert_eq!(
        states,
        [
            Some(CoreState::Queued(CopyKind::Message(Round::First))),
            None
        ]
    );
}

#[tokio::test]
async fn the_copies_of_an_account_that_is_no_contact_are_dropped_and_counted() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let node = node_of(&mut bob);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let planted = [
        plant_mailbox_copy(&alice, &bob),
        plant_mailbox_copy(&alice, &bob),
    ];
    let account = SdkAccountId::from_crypto(bob.account_id());

    let report = messenger
        .resend_queued(&mut inbox, &account, &card_at(&bob, 1), &network)
        .await
        .unwrap();

    assert_eq!(
        (
            report.sent(),
            report.still_queued(),
            report.failed(),
            report.dropped()
        ),
        (0, 0, 0, 2)
    );
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    for copy in &planted {
        assert_eq!(
            alice.profile.queue_state(&address, &copy.id).unwrap(),
            Some(CoreState::Dropped(DropReason::ContactGone))
        );
    }
}

#[tokio::test]
async fn a_verified_contact_whose_identity_changed_keeps_its_copies_queued_and_gets_none() {
    let (alice, bob, node) = scene(true).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();
    let copy = sent.copies()[0];
    let account = SdkAccountId::from_crypto(bob.account_id());
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);
    let attempts = mesh.intro_attempts();

    let report = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        (
            report.sent(),
            report.still_queued(),
            report.failed(),
            report.dropped()
        ),
        (0, 1, 0, 0)
    );
    assert_eq!(
        mesh.intro_attempts(),
        attempts,
        "the gate runs before a send"
    );
    assert_eq!(
        messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Queued),
        "kept, not dropped"
    );
}

#[tokio::test]
async fn an_intro_copy_its_custodian_refuses_for_good_ends_as_failed_and_is_not_sent_again() {
    let (alice, bob, node) = scene(true).await;
    node.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();
    let copy = sent.copies()[0];
    let account = SdkAccountId::from_crypto(bob.account_id());

    let report = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();
    let attempts = mesh.intro_attempts();
    let again = messenger
        .resend_queued(&mut inbox, &account, &card, &network)
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (0, 0, 1)
    );
    assert_eq!(
        messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Failed(FailedReason::Unreachable))
    );
    assert_eq!(again, ResendReport::default());
    assert_eq!(mesh.intro_attempts(), attempts, "an ended copy is not sent");
}

#[tokio::test]
async fn an_intro_a_node_refuses_for_good_at_the_first_send_ends_its_copy_as_failed() {
    let (alice, bob, node) = scene(false).await;
    node.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();

    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Unreachable(_))]),
        "{sent:?}"
    );
    let copy = sent.copies()[0];
    assert_eq!(
        messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Failed(FailedReason::Unreachable)),
        "a copy that was refused for good is not left queued"
    );
}

#[tokio::test]
async fn a_send_refused_before_any_copy_is_queued_is_the_error_of_its_first_failed_device() {
    let (alice, bob, node) = scene(true).await;
    alice.profile.set_outbox_settings(smallest_device_cap());
    let mesh = node.mesh.clone();
    mesh.answer_intros((0..40).map(|_| refusal()));
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    for index in 0..16 {
        let sent = messenger
            .send(
                &mut inbox,
                &card,
                &network,
                format!("fill {index}").as_bytes(),
            )
            .await
            .unwrap();
        assert!(
            matches!(sent.devices(), [(_, Delivery::Queued)]),
            "{sent:?}"
        );
    }

    let refused = messenger
        .send(&mut inbox, &card, &network, b"one too many")
        .await;

    assert!(
        matches!(
            refused,
            Err(SdkError::OutboxFull(crate::messenger::OutboxCap::Device))
        ),
        "{refused:?}"
    );
    assert_eq!(
        texts_of(&alice, &bob).len(),
        16,
        "the refused text has no history row"
    );
}

#[tokio::test]
async fn a_finished_copy_is_pruned_once_past_its_retention_and_not_before() {
    let alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    let settings = alice.profile.outbox_settings();
    let now = alice.profile.outbox_now().unwrap();
    let retention = settings.terminal_retention().as_secs();
    let (old, recent) = (
        plant_mailbox_copy(&alice, &bob),
        plant_mailbox_copy(&alice, &bob),
    );
    let finish = |copy: &QueueCopy, finished_at: u64| {
        alice
            .profile
            .database
            .transaction(|transaction| {
                outbox::finish_in(
                    transaction,
                    &settings,
                    &address,
                    &copy.id,
                    Trigger::NodeAccepted,
                    finished_at,
                )
            })
            .unwrap();
    };
    finish(&old, now - retention - 10);
    finish(&recent, now);

    let first = alice.profile.prune_finished_copies().unwrap();
    let second = alice.profile.prune_finished_copies().unwrap();

    assert_eq!((first, second), (1, 0), "the old record only, once");
    assert_eq!(alice.profile.queue_state(&address, &old.id).unwrap(), None);
    assert_eq!(
        alice.profile.queue_state(&address, &recent.id).unwrap(),
        Some(CoreState::Sent)
    );
}

#[tokio::test]
async fn the_retry_jitter_is_a_draw_below_its_bound_and_is_not_a_constant() {
    let alice = party("alice", 3).await;

    let draws: Vec<u64> = (0..64)
        .map(|_| alice.profile.outbox_retry_jitter(1000, &TestClock))
        .collect();

    assert!(draws.iter().all(|draw| *draw < 1000), "{draws:?}");
    assert!(
        draws.iter().any(|draw| *draw != draws[0]),
        "64 draws of 1000 are not all {}",
        draws[0]
    );
    assert_eq!(alice.profile.outbox_retry_jitter(0, &TestClock), 0);
}

#[tokio::test]
async fn the_wait_of_an_address_is_its_backoff_between_the_jittered_bounds() {
    let alice = party("alice", 3).await;
    let settings = alice.profile.outbox_settings();
    let bounds = |failures: u32| {
        (
            duration_ms(settings.next_attempt(failures, |_| 0)),
            duration_ms(settings.next_attempt(failures, |bound| bound - 1)),
        )
    };

    for failures in [0, 3, 20] {
        let (lowest, highest) = bounds(failures);
        let wait = alice.profile.outbox_wait_ms(failures, &TestClock);

        assert!(
            (lowest..=highest).contains(&wait),
            "{failures} failures: {wait} ms is not in {lowest}..={highest}"
        );
    }
    assert!(
        bounds(0).1 < bounds(20).0,
        "the wait of a long failure run is above the longest first wait"
    );
}

/// A connector of one node that counts the reads of the own mailbox: a test sees whether a
/// `DENIED` was followed by a read.
pub(super) struct Watched {
    pub(super) node: OneNode,
    pub(super) reads: Arc<AtomicUsize>,
    /// While `false`, no connection to the directory opens: no node answers the list.
    pub(super) directory_up: Arc<AtomicBool>,
    /// How many more connections to the directory open before none does (`usize::MAX`: no limit).
    pub(super) directory_budget: Arc<AtomicUsize>,
    /// What the own mailbox serves.
    pub(super) post: OwnPost,
}

/// What a read of the own mailbox gives: the test sets it. The node keeps every blob until the
/// test takes it away, so a handled blob is served again, as after a confirm that was lost.
#[derive(Clone, Default)]
pub(super) struct OwnPost(Arc<std::sync::Mutex<Post>>);

#[derive(Default)]
struct Post {
    blobs: Vec<Vec<u8>>,
    /// What the mailbox holds after the next answered read.
    arrives: Option<Vec<Vec<u8>>>,
    mode: PostMode,
}

/// How the node answers a read of the own mailbox.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum PostMode {
    #[default]
    Answers,
    /// The read fails.
    Refuses,
    /// The read never ends.
    Hangs,
}

impl OwnPost {
    /// The mailbox holds `blobs` and nothing else.
    pub(super) fn hold(&self, blobs: Vec<Vec<u8>>) {
        self.0.lock().unwrap().blobs = blobs;
    }

    /// `blobs` arrive in the mailbox right after its next answered read.
    pub(super) fn arrive_after_a_read(&self, blobs: Vec<Vec<u8>>) {
        self.0.lock().unwrap().arrives = Some(blobs);
    }

    pub(super) fn set_mode(&self, mode: PostMode) {
        self.0.lock().unwrap().mode = mode;
    }

    /// The answer of one read; `None` for a read that never ends.
    fn answer(&self) -> Option<Result<Vec<Vec<u8>>, TransportError>> {
        let mut post = self.0.lock().unwrap();
        match post.mode {
            PostMode::Answers => {
                let next = post.arrives.take().unwrap_or_else(|| post.blobs.clone());
                Some(Ok(std::mem::replace(&mut post.blobs, next)))
            }
            PostMode::Refuses => Some(Err(TransportError::TimedOut)),
            PostMode::Hangs => None,
        }
    }
}

pub(super) struct WatchedOwn {
    inner: <OneNode as NodeConnector>::Own,
    reads: Arc<AtomicUsize>,
    post: OwnPost,
}

impl NodeConnector for Watched {
    type Own = WatchedOwn;
    type Outbound = <OneNode as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send {
        let connecting = self.node.connect_own(network, address);
        let reads = Arc::clone(&self.reads);
        let post = self.post.clone();
        async move {
            Ok(WatchedOwn {
                inner: connecting.await?,
                reads,
                post,
            })
        }
    }

    fn connect_outbound(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        hook_slot::run(&BEFORE_OUTBOUND, |hook| hook());
        self.node.connect_outbound(entry, address)
    }
}

thread_local! {
    /// What runs when a connection for a blob opens: the seal is stored and the node was not asked
    /// yet. Empty unless a test sets it.
    static BEFORE_OUTBOUND: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Sets the hook of the connections for blobs until the returned guard is dropped.
pub(super) fn set_before_outbound(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_OUTBOUND, Box::new(hook))
}

thread_local! {
    /// What runs when a connection to the directory opens: another handle that writes while a
    /// node is asked. Empty unless a test sets it.
    static BEFORE_DIRECTORY: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Sets the directory hook of this test until the returned guard is dropped.
pub(super) fn set_before_directory(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_DIRECTORY, Box::new(hook))
}

impl DirectoryConnector for Watched {
    type Node = SharedDirectory;

    fn connect_directory(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<SharedDirectory, TransportError>> + Send {
        hook_slot::run(&BEFORE_DIRECTORY, |hook| hook());
        let connecting = self.node.connect_directory(entry, address);
        let budget = self
            .directory_budget
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                (left != usize::MAX).then(|| left.saturating_sub(1))
            });
        let up = self.directory_up.load(Ordering::SeqCst) && budget != Ok(0);
        async move {
            if up {
                connecting.await
            } else {
                Err(TransportError::TimedOut)
            }
        }
    }
}

impl OwnMailboxNode for WatchedOwn {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.register(record, permit)
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        self.inner.node_peer_id()
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.was_asked();
        let answer = self.post.answer();
        async move {
            match answer {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        }
    }

    fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.confirm(mailbox_key, confirm_ts_ms, digests)
    }
}

/// A grant of the mailbox `[7; 32]` in `public` at registration `version`, naming the test node
/// `node`, the way the wire carries it.
fn grant_at(node: u8, version: u64) -> ReceivedWriteGrant {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[7_u8; 32]);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&version.to_be_bytes());
    crate::grant_node::append_node_for_tests(&mut record, node);
    WriteGrant::parse(&record).unwrap()
}

/// Alice keeps the grant of Bob's mailbox `[7; 32]` in `public`, at node 1.
pub(super) fn keep_grant_of(alice: &Party, bob: &Party) {
    keep_grant_at(alice, bob, 1, 1);
}

/// Alice keeps the grant of Bob's mailbox `[7; 32]` in `public` at registration `version`, naming
/// the test node `node`.
pub(super) fn keep_grant_at(alice: &Party, bob: &Party, node: u8, version: u64) {
    let sender = bob.remote();
    let networks = [public()];
    alice.profile.keep_received_grant(
        &GrantSource {
            held_holder: Some(&sender),
            sender: &sender,
            sender_networks: &networks,
        },
        &grant_at(node, version),
    );
}

/// What a resend of a queued `Put` copy did: the report, the reads of the own mailbox it made and
/// the `Put`s that reached the mailbox of the grant.
struct PutRun {
    report: ResendReport,
    reads: usize,
    puts: usize,
}

/// Alice sends once to Bob (a node takes it), holds Bob's grant, queues one `Put` copy for his
/// device, and resends it while the node answers the first `Put` with `answer`.
async fn resend_a_put_copy(answer: TransportError) -> PutRun {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let reads = Arc::new(AtomicUsize::new(0));
    let watched = Watched {
        node,
        reads: Arc::clone(&reads),
        directory_up: Arc::new(AtomicBool::new(true)),
        directory_budget: Arc::new(AtomicUsize::new(usize::MAX)),
        post: OwnPost::default(),
    };
    let messenger = Messenger::new(watched, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    plant_mailbox_copy(&alice, &bob);
    mesh.answer_puts([Err(answer)]);
    let reads_before = reads.load(Ordering::SeqCst);

    let report = messenger
        .resend_queued(
            &mut inbox,
            &SdkAccountId::from_crypto(bob.account_id()),
            &card,
            &network,
        )
        .await
        .unwrap();

    PutRun {
        report,
        reads: reads.load(Ordering::SeqCst) - reads_before,
        puts: mesh.put_attempts([7; 32]),
    }
}

pub(super) const DENIED: TransportError = TransportError::Rejected(ErrorCode::Denied);

#[tokio::test]
async fn a_denied_put_reads_the_own_mailbox_once_and_ends_a_control_copy_whose_grant_did_not_change()
 {
    let run = resend_a_put_copy(DENIED).await;

    assert_eq!(run.reads, 1, "the own mailbox is read after a DENIED");
    assert_eq!(run.puts, 1, "the same grant is not put with again");
    assert_eq!((run.report.sent(), run.report.still_queued()), (0, 0));
    assert_eq!(run.report.failed(), 1, "the ended copy is counted");
}

#[tokio::test]
async fn a_put_the_node_cannot_answer_does_not_read_the_own_mailbox() {
    let run = resend_a_put_copy(TransportError::TimedOut).await;

    assert_eq!(run.reads, 0, "only a DENIED reads the own mailbox");
    assert_eq!(run.puts, 1);
    assert_eq!((run.report.sent(), run.report.still_queued()), (0, 1));
}

#[tokio::test]
async fn a_message_queued_behind_an_intro_copy_goes_to_the_custodian_of_that_copy() {
    let (alice, bob, node) = scene(true).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let first = messenger
        .send(&mut inbox, &card_at(&bob, 3), &network, b"first")
        .await
        .unwrap();
    assert!(
        matches!(first.devices(), [(_, Delivery::Queued)]),
        "{first:?}"
    );
    // The mailbox node is the first address; the intro nodes are the others: 2 and 3.
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(1), node_address(2), node_address(3)],
    )
    .unwrap();

    let second = messenger
        .send(&mut inbox, &card, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Intro)]),
        "{second:?}"
    );
    assert_eq!(
        mesh.intro_addresses(),
        [node_address(3), node_address(3), node_address(3)],
        "the copy behind is bound to the node of the copy ahead, not to the first intro node"
    );
}

#[tokio::test]
async fn a_message_behind_a_put_copy_with_no_grant_is_queued_for_the_intro_node() {
    let (alice, bob, node) = scene(false).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    messenger
        .send(&mut inbox, &card, &network, b"first")
        .await
        .unwrap();
    let ahead = plant_mailbox_copy(&alice, &bob);

    let behind = messenger
        .send(&mut inbox, &card, &network, b"behind")
        .await
        .unwrap();

    assert!(
        matches!(behind.devices(), [(_, Delivery::Queued)]),
        "{behind:?}"
    );
    alice
        .profile
        .end_queued_copy(&bob.remote(), &ahead.id, Trigger::NodeAccepted)
        .unwrap();
    let head = alice
        .profile
        .queue_head(
            &SessionRecordAddress::of(&bob.remote()).unwrap(),
            &OwnMailboxes::unread(b"public"),
        )
        .unwrap()
        .unwrap();
    assert!(
        matches!(head.route(), Route::Intro { custodian, .. } if *custodian == fixed_peer_id(1).to_bytes()),
        "a device with no grant is not sent a copy by Put"
    );
}

#[tokio::test]
async fn a_put_a_node_denied_with_a_grant_that_did_not_change_falls_to_the_intro_queue() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    messenger
        .send(&mut inbox, &card, &network, b"first")
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    mesh.answer_puts([Err(DENIED)]);

    let second = messenger
        .send(&mut inbox, &card, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Intro)]),
        "{second:?}"
    );
    assert_eq!(
        mesh.put_attempts([7; 32]),
        1,
        "the grant the node refused is not put with again"
    );
}

/// Alice, who has sent Bob one message that a node took, over a messenger whose directory the
/// test can take down.
struct Downable<'a> {
    messenger: Messenger<'a, Watched>,
    inbox:
        crate::Receiver<'a, <Watched as NodeConnector>::Own, <Watched as NodeConnector>::Outbound>,
    directory_up: Arc<AtomicBool>,
    card: ContactCard,
    network: SdkNetworkId,
    account: SdkAccountId,
}

async fn downable<'a>(alice: &'a Party, bob: &Party, node: OneNode) -> Downable<'a> {
    let directory_up = Arc::new(AtomicBool::new(true));
    let watched = Watched {
        node,
        reads: Arc::new(AtomicUsize::new(0)),
        directory_up: Arc::clone(&directory_up),
        directory_budget: Arc::new(AtomicUsize::new(usize::MAX)),
        post: OwnPost::default(),
    };
    let messenger = Messenger::new(watched, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(bob, 1);
    messenger
        .send(&mut inbox, &card, &network, b"first")
        .await
        .unwrap();
    Downable {
        messenger,
        inbox,
        directory_up,
        card,
        network,
        account: SdkAccountId::from_crypto(bob.account_id()),
    }
}

impl Downable<'_> {
    async fn resend(&mut self) -> Result<ResendReport, SdkError> {
        self.messenger
            .resend_queued(&mut self.inbox, &self.account, &self.card, &self.network)
            .await
    }
}

#[tokio::test]
async fn an_over_age_copy_ends_as_expired_though_no_node_answers_the_list() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let mut run = downable(&alice, &bob, node).await;
    let stale = plant_stale_copy(&alice, &bob.remote());
    run.directory_up.store(false, Ordering::SeqCst);
    let attempts = mesh.intro_attempts();

    let report = run.resend().await.unwrap();

    assert_eq!(
        (report.failed(), report.sent(), report.still_queued()),
        (1, 0, 0)
    );
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    assert_eq!(
        alice.profile.queue_state(&address, &stale.id).unwrap(),
        Some(CoreState::Failed(FailureReason::Expired))
    );
    assert_eq!(mesh.intro_attempts(), attempts, "no node was asked");
}

#[tokio::test]
async fn a_failed_list_fetch_ends_the_over_age_copies_and_keeps_the_others_queued() {
    let (alice, bob, node) = scene(false).await;
    let mut run = downable(&alice, &bob, node).await;
    let stale = plant_stale_copy(&alice, &bob.remote());
    let fresh = plant_mailbox_copy(&alice, &bob);
    run.directory_up.store(false, Ordering::SeqCst);

    let failed = run.resend().await;

    assert!(matches!(failed, Err(SdkError::Transport(_))), "{failed:?}");
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    assert_eq!(
        alice.profile.queue_state(&address, &stale.id).unwrap(),
        Some(CoreState::Failed(FailureReason::Expired)),
        "the age limit needs no node"
    );
    assert_eq!(
        alice.profile.queue_state(&address, &fresh.id).unwrap(),
        Some(CoreState::Queued(CopyKind::Control))
    );
}

#[tokio::test]
async fn an_over_age_copy_under_an_address_no_list_names_ends_too() {
    let (alice, bob, node) = scene(false).await;
    let mut run = downable(&alice, &bob, node).await;
    // Another device of Bob's account, with a key that Bob's list does not hold.
    let unlisted = party_as_device("bob", 3, 2).await;
    let stale = plant_stale_copy(&alice, &unlisted.remote());
    run.directory_up.store(false, Ordering::SeqCst);

    let report = run.resend().await.unwrap();

    assert_eq!(report.failed(), 1);
    assert_eq!(
        alice
            .profile
            .queue_state(
                &SessionRecordAddress::of(&unlisted.remote()).unwrap(),
                &stale.id
            )
            .unwrap(),
        Some(CoreState::Failed(FailureReason::Expired))
    );
}

#[tokio::test]
async fn a_put_copy_sealed_for_another_network_is_not_sent_by_this_one_and_waits_for_nothing() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let mut run = downable(&alice, &bob, node).await;
    keep_grant_of(&alice, &bob);
    let private = plant_put_copy(&alice, &bob, b"private");

    let first = run.resend().await.unwrap();
    let second = run.resend().await.unwrap();

    for report in [first, second] {
        assert_eq!((report.sent(), report.still_queued()), (0, 0));
        assert_eq!(report.to_send(), 1, "it is left for its own network");
        let next = report.next_attempt().unwrap();
        assert!(
            next <= clock().now(),
            "nothing failed: the address does not wait"
        );
    }
    assert_eq!(
        mesh.put_attempts([7; 32]),
        0,
        "no Put by the grant of public"
    );
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    assert_eq!(
        alice.profile.queue_state(&address, &private.id).unwrap(),
        Some(CoreState::Queued(CopyKind::Control))
    );
}

#[tokio::test]
async fn a_message_goes_by_put_after_the_put_copy_of_its_network_and_past_the_one_of_another() {
    for (network, puts) in [(&b"public"[..], 2), (&b"private"[..], 1)] {
        let (alice, bob, node) = scene(false).await;
        let mesh = node.mesh.clone();
        let mut run = downable(&alice, &bob, node).await;
        keep_grant_of(&alice, &bob);
        plant_put_copy(&alice, &bob, network);

        let behind = run
            .messenger
            .send(&mut run.inbox, &run.card, &run.network, b"behind")
            .await
            .unwrap();

        assert!(
            matches!(behind.devices(), [(_, Delivery::Put)]),
            "{behind:?}"
        );
        assert_eq!(mesh.put_attempts([7; 32]), puts);
    }
}

#[tokio::test]
async fn an_intro_copy_the_custodian_refuses_behind_a_queued_copy_is_reported_as_unreachable() {
    let (alice, bob, node) = scene(true).await;
    node.mesh
        .answer_intros([Ok(()), Err(IntroSendError::PutRefused)]);
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = card_at(&bob, 1);
    let first = messenger
        .send(&mut inbox, &card, &network, b"first")
        .await
        .unwrap();
    assert!(
        matches!(first.devices(), [(_, Delivery::Queued)]),
        "{first:?}"
    );

    let second = messenger
        .send(&mut inbox, &card, &network, b"second")
        .await
        .unwrap();

    assert!(
        matches!(second.devices(), [(_, Delivery::Unreachable(_))]),
        "{second:?}"
    );
    let copy = second.copies()[0];
    assert_eq!(
        messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Failed(FailedReason::Unreachable))
    );
}

#[tokio::test]
async fn an_intro_copy_the_next_node_replaces_keeps_its_id_and_ends_nothing() {
    // The first intro node (2) times out, the second (3) takes the message: no node refused
    // anything, so no copy ended as refused, and the copy of node 3 is the copy of node 2 on
    // another route: one id, one record, no finished record.
    let (alice, bob, node) = scene(true).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let card = ContactCard::new_crypto(
        &bob.account_id(),
        &[node_address(1), node_address(2), node_address(3)],
    )
    .unwrap();

    let sent = messenger
        .send(&mut inbox, &card, &network, b"to bob")
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(sent.copies().len(), 1, "one live copy for the device");
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    assert_eq!(
        alice.profile.finished_states_for_test(&address).unwrap(),
        [],
        "the copy the taken one replaced ended nothing"
    );
    assert_eq!(
        alice
            .profile
            .copy_state(&sent.copies()[0].id.to_core())
            .unwrap(),
        Some(CoreState::AwaitingAck(Round::First)),
        "one copy was taken and awaits its acknowledgement"
    );
}

#[tokio::test]
async fn a_copy_whose_key_was_revoked_still_reads_as_dropped() {
    let (alice, bob, node) = scene(true).await;
    let messenger = Messenger::new(node, &alice.profile, clock()).unwrap();
    let network = SdkNetworkId::from_proto(public());
    let mut inbox = messenger.publish_inbox(&network, &roles()).await.unwrap();
    let sent = messenger
        .send(&mut inbox, &card_at(&bob, 1), &network, b"to bob")
        .await
        .unwrap();
    let copy = sent.copies()[0];
    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();

    let state = messenger.outbox_state(&copy.id);

    assert_eq!(
        state.unwrap(),
        Some(DeliveryState::Dropped(DroppedReason::Revoked)),
        "the device id has no active holder any more"
    );
}
