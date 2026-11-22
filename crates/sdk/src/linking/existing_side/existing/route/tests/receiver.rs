// SPDX-License-Identifier: AGPL-3.0-only
//! Rule A1 on the messenger's [`Receiver`]: a blob of the own mailbox that
//! names the pending temporary identity is the linking handler's and never
//! reaches the normal handler, whatever the handler does with it (card PS-725;
//! review SL-PS024, I2 and I4). Real signed records, a real profile and real
//! libsignal sessions; only the node that serves the mailbox is a stand-in.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_core::{account::Account, envelope::Envelope, padding, payload::BlobSource};
use pigeon_crypto::mailbox_write_proof::PutSigner;
use pigeon_crypto::{
    clock::Clock, mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    secret_payload::SecretPayload,
};
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};
use zeroize::Zeroizing;

use crate::{
    error::{SdkError, TransportError},
    linking::{
        InboxOutcome, LinkingError, OwnLinking, ReplyError, ReplyEvent,
        existing_side::existing::tests::scene::{ProfileHold, Scene, permanent_key},
    },
    mailbox_vault::MailboxVault as _,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, Messenger, Opens, ProfileOpens, Receiver},
    node_roles::NodeRoles,
    port::{IntroNode, NodeConnector, OutboundNode, OwnIntroQueue, OwnMailboxNode},
    profile::{Profile, ReceiveError, Received},
};

/// The class N side of the receivers of this file: its intro queue is empty.
struct NoIntro;

crate::port::impl_no_intro_queue!(NoIntro);

/// A node that serves the same blobs on every read.
struct ServedBlobs(Vec<Vec<u8>>);

impl OwnMailboxNode for ServedBlobs {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(self.0.clone()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

/// The receiver of the account of `scene`, over a mailbox that holds `blobs`
/// and the real inbox of the scene's profile as its normal handler.
fn receiver_of<'p>(
    scene: &'p Scene,
    linking: &OwnLinking,
    blobs: Vec<Vec<u8>>,
) -> Receiver<'p, ServedBlobs, NoIntro> {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let opens = Box::new(ProfileOpens::new(scene.profile.inbox(clock)));
    receiver_with(scene, linking, blobs, opens)
}

/// A normal handler that opens every blob it is given and counts them: it
/// sees whether a blob reached the normal handler at all, which the real inbox
/// cannot show for a blob it refuses (a message of the temporary identity can
/// only be sealed with that identity's private key, which only the new device
/// holds). It confirms no sender (only a list served in an open does), so what
/// it opens is an unconfirmed message.
struct OpensEverything(Arc<AtomicUsize>);

impl Opens for OpensEverything {
    fn open(
        &mut self,
        _account: &Account,
        _blob: &[u8],
        _source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Received::Unconfirmed(Zeroizing::new(
            b"opened by the normal handler".to_vec(),
        )))
    }
}

/// A receiver whose normal handler is [`OpensEverything`], and the count of
/// the blobs that reached it.
fn counting_receiver_of<'p>(
    scene: &'p Scene,
    linking: &OwnLinking,
    blobs: Vec<Vec<u8>>,
) -> (Receiver<'p, ServedBlobs, NoIntro>, Arc<AtomicUsize>) {
    let reached = Arc::new(AtomicUsize::new(0));
    let handler = Box::new(OpensEverything(Arc::clone(&reached)));
    (receiver_with(scene, linking, blobs, handler), reached)
}

fn receiver_with<'p>(
    scene: &'p Scene,
    linking: &OwnLinking,
    blobs: Vec<Vec<u8>>,
    handler: Box<dyn Opens + 'p>,
) -> Receiver<'p, ServedBlobs, NoIntro> {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let mailbox = scene
        .profile
        .create(&network, clock.as_ref())
        .expect("mailbox");
    let account = scene.profile.device_account().expect("account");
    Receiver::from_parts(
        &scene.profile,
        Arc::new(account),
        (ServedBlobs(blobs), NoIntro),
        handler,
        (mailbox, linking.clone()),
    )
}

#[tokio::test]
async fn every_mailbox_blob_goes_to_the_linking_state_first() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let (mut receiver, reached) = counting_receiver_of(&scene, &linking, vec![blob]);

    let outcome = receiver.poll().await.expect("polled");

    assert!(
        matches!(outcome, Some(InboxOutcome::Linking(ReplyEvent::Dropped))),
        "the handler's drop is the end of the blob"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the normal handler must not see a blob that names the pending identity"
    );
    assert!(linking.lock().await.pending().is_some(), "the wait goes on");
}

#[tokio::test]
async fn the_same_blob_with_no_linking_pending_reaches_the_normal_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let (mut receiver, reached) = counting_receiver_of(&scene, &linking, vec![blob]);
    linking.lock().await.cancel_pending();

    let outcome = receiver.poll().await.expect("polled");

    assert!(matches!(outcome, Some(InboxOutcome::UnconfirmedMessage(_))));
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "control: without a pending linking the blob is the normal handler's"
    );
}

#[tokio::test]
async fn a_reply_that_names_the_pending_identity_is_held_by_the_linking_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let (mut receiver, reached) = counting_receiver_of(&scene, &linking, vec![blob]);

    let outcome = receiver.poll().await.expect("polled");

    assert!(matches!(
        outcome,
        Some(InboxOutcome::Linking(ReplyEvent::Held))
    ));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_blob_of_another_sender_goes_to_the_normal_handler_and_is_skipped_there() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut other = Envelope::decode(&blob).expect("envelope");
    other.sender_identity = scene
        .existing
        .account
        .identity()
        .expect("identity")
        .public_key()
        .expect("key");
    let mut receiver = receiver_of(&scene, &linking, vec![other.encode()]);

    let outcome = receiver.poll().await.expect("polled");

    assert!(
        outcome.is_none(),
        "the normal handler saw the blob, could not open it and skipped it"
    );
    assert!(
        linking.lock().await.pending().is_some(),
        "the linking is untouched"
    );
}

#[tokio::test]
async fn receive_returns_the_linking_outcome_of_the_blob_it_found() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut receiver = receiver_of(&scene, &linking, vec![blob]);

    let outcome = receiver
        .receive(Duration::from_secs(5), MIN_RECEIVE_POLL_INTERVAL)
        .await
        .expect("received");

    assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
}

#[tokio::test]
async fn receive_times_out_when_the_mailbox_holds_nothing_for_anybody() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let mut receiver = receiver_of(&scene, &linking, Vec::new());

    let outcome = receiver
        .receive(Duration::from_millis(30), MIN_RECEIVE_POLL_INTERVAL)
        .await;

    assert!(matches!(outcome, Err(SdkError::NothingReceived)));
}

/// A node that counts the reads it is asked for and serves nothing.
struct CountedReads(Arc<AtomicUsize>);

impl OwnMailboxNode for CountedReads {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(Vec::new()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

/// Calls `receive` with `interval` on a mailbox that holds nothing and returns
/// the outcome and how many reads reached the node.
async fn receive_with_interval(interval: Duration) -> (Result<InboxOutcome, SdkError>, usize) {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let reads = Arc::new(AtomicUsize::new(0));
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let mailbox = scene
        .profile
        .create(&network, clock.as_ref())
        .expect("mailbox");
    let account = scene.profile.device_account().expect("account");
    let mut receiver = Receiver::from_parts(
        &scene.profile,
        Arc::new(account),
        (CountedReads(Arc::clone(&reads)), NoIntro),
        Box::new(ProfileOpens::new(scene.profile.inbox(clock))),
        (mailbox, linking),
    );

    let outcome = receiver.receive(Duration::from_millis(30), interval).await;

    (outcome, reads.load(Ordering::SeqCst))
}

fn floor_error() -> SdkError {
    SdkError::PollIntervalBelowFloor {
        minimum: MIN_RECEIVE_POLL_INTERVAL,
    }
}

#[tokio::test]
async fn receive_refuses_a_zero_interval_before_reading_the_node() {
    let (outcome, reads) = receive_with_interval(Duration::ZERO).await;

    assert_eq!(outcome.err(), Some(floor_error()));
    assert_eq!(reads, 0, "the refusal comes before any read");
}

#[tokio::test]
async fn receive_refuses_an_interval_one_millisecond_below_the_floor_before_reading_the_node() {
    let (outcome, reads) = receive_with_interval(Duration::from_millis(499)).await;

    assert_eq!(outcome.err(), Some(floor_error()));
    assert_eq!(reads, 0, "the refusal comes before any read");
}

#[tokio::test]
async fn receive_accepts_an_interval_exactly_at_the_floor() {
    let (outcome, reads) = receive_with_interval(Duration::from_millis(500)).await;

    assert!(matches!(outcome, Err(SdkError::NothingReceived)));
    assert_eq!(reads, 1, "the first read happens at once, then the wait");
}

#[test]
fn the_floor_error_names_only_the_floor() {
    assert_eq!(
        floor_error().to_string(),
        "the receive poll interval is below the floor of 500 ms"
    );
}

#[tokio::test]
async fn a_reply_that_decrypts_but_does_not_parse_ends_the_linking_through_poll() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = unreadable_reply_blob(&mut scene);
    let mut receiver = receiver_of(&scene, &linking, vec![blob]);

    let outcome = receiver.poll().await;

    assert!(
        matches!(
            outcome,
            Err(SdkError::Linking(LinkingError::ReplyUnreadable(
                ReplyError::Truncated
            )))
        ),
        "a one-byte reply is refused by the reply reader, not by the padding"
    );
    assert!(linking.lock().await.pending().is_none());
}

/// A node that serves `blobs` on every read and counts the confirms it is asked
/// for, without deleting anything.
struct ServedAndConfirmed(Vec<Vec<u8>>, Arc<AtomicUsize>);

impl OwnMailboxNode for ServedAndConfirmed {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(self.0.clone()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.1.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(()))
    }
}

#[tokio::test]
async fn the_reply_that_ended_the_linking_is_confirmed_once_and_is_not_handled_again() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = unreadable_reply_blob(&mut scene);
    let confirms = Arc::new(AtomicUsize::new(0));
    let mut receiver = receiver_over(
        &scene,
        &linking,
        (
            ServedAndConfirmed(vec![blob], Arc::clone(&confirms)),
            NoIntro,
        ),
    );

    let ended = receiver.poll().await;
    let after = receiver.poll().await;

    assert!(
        matches!(
            ended,
            Err(SdkError::Linking(LinkingError::ReplyUnreadable(_)))
        ),
        "the linking is over"
    );
    assert!(
        matches!(after, Ok(None)),
        "the blob is not given to the handler again"
    );
    assert_eq!(
        confirms.load(Ordering::SeqCst),
        1,
        "a reply that can never open is confirmed, once"
    );
}

/// A reply blob that decrypts and then fails the strict reader (the reply
/// reader refuses a one-byte reply in a plain ratchet padding, padding version
/// 2, written by `padding::ratchet_header`: the padding is canonical, so the
/// refusal is the reply's): the linking handler takes it and the linking is
/// over.
fn unreadable_reply_blob(scene: &mut Scene) -> Vec<u8> {
    let reply = [0xFF_u8];
    let size = padding::ratchet_padded_size(reply.len()).expect("size");
    let mut payload = SecretPayload::with_capacity(size).expect("capacity");
    payload
        .extend_from_slice(&padding::ratchet_header(reply.len()).expect("header"))
        .expect("header");
    payload.extend_from_slice(&reply).expect("reply");
    payload.pad_with_zeros_to(size).expect("padded");
    scene.blob_of_payload(&payload)
}

/// The blob of another sender made from `reply`: it is the reply's envelope
/// under the existing device's own identity, so it names no pending temporary
/// identity and the linking state leaves it alone.
fn ordinary_blob_of(scene: &Scene, reply: &[u8]) -> Vec<u8> {
    let mut other = Envelope::decode(reply).expect("envelope");
    other.sender_identity = scene
        .existing
        .account
        .identity()
        .expect("identity")
        .public_key()
        .expect("key");
    other.encode()
}

#[tokio::test]
async fn the_linking_only_read_takes_the_reply_behind_an_ordinary_blob_and_confirms_it_once() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let reply = scene.confirmed_blob(&permanent_key(), &[]);
    let ordinary = ordinary_blob_of(&scene, &reply);
    let confirms = Arc::new(AtomicUsize::new(0));
    let mut receiver = receiver_over(
        &scene,
        &linking,
        (
            ServedAndConfirmed(vec![ordinary, reply], Arc::clone(&confirms)),
            NoIntro,
        ),
    );

    let taken = receiver.poll_linking().await.expect("polled");

    assert_eq!(taken, Some(ReplyEvent::Held));
    assert_eq!(
        confirms.load(Ordering::SeqCst),
        0,
        "the reply is confirmed by the next poll, not by the one that returns it"
    );

    for _ in 0..2 {
        assert_eq!(receiver.poll_linking().await.expect("polled"), None);
    }

    assert_eq!(
        confirms.load(Ordering::SeqCst),
        1,
        "the reply is confirmed once, the ordinary blob never"
    );
}

#[tokio::test]
async fn the_linking_only_read_never_gives_a_blob_of_another_sender_to_the_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let reply = scene.confirmed_blob(&permanent_key(), &[]);
    let ordinary = ordinary_blob_of(&scene, &reply);
    let (mut receiver, reached) = counting_receiver_of(&scene, &linking, vec![ordinary]);

    let first = receiver.poll_linking().await.expect("polled");

    assert_eq!(first, None);
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    assert!(
        linking.lock().await.pending().is_some(),
        "the linking is untouched"
    );

    let normal = receiver.poll().await.expect("polled");

    assert!(matches!(normal, Some(InboxOutcome::UnconfirmedMessage(_))));
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "control: the normal poll gives the same blob to the handler"
    );
}

#[tokio::test]
async fn a_reply_that_breaks_the_reader_ends_the_linking_through_the_linking_only_read_too() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = unreadable_reply_blob(&mut scene);
    let confirms = Arc::new(AtomicUsize::new(0));
    let mut receiver = receiver_over(
        &scene,
        &linking,
        (
            ServedAndConfirmed(vec![blob], Arc::clone(&confirms)),
            NoIntro,
        ),
    );

    let ended = receiver.poll_linking().await;
    let after = receiver.poll_linking().await;

    assert!(matches!(
        ended,
        Err(SdkError::Linking(LinkingError::ReplyUnreadable(_)))
    ));
    assert_eq!(after, Ok(None));
    assert!(linking.lock().await.pending().is_none());
    assert_eq!(
        confirms.load(Ordering::SeqCst),
        1,
        "a reply that can never open is confirmed, once"
    );
}

/// A connector whose only node serves `blobs` from its own mailbox and takes no
/// write, for a messenger over a real profile.
struct ServedConnector(Vec<Vec<u8>>);

/// The class N side of [`ServedConnector`]: refuses every write, serves no intro.
struct NoWrites;

impl OutboundNode for NoWrites {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: crate::port::PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

crate::port::impl_no_intro_queue!(NoWrites);

impl NodeConnector for ServedConnector {
    type Own = ServedBlobs;
    type Outbound = NoWrites;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<ServedBlobs, TransportError>> + Send {
        std::future::ready(Ok(ServedBlobs(self.0.clone())))
    }

    fn connect_outbound(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoWrites, TransportError>> + Send {
        std::future::ready(Ok(NoWrites))
    }
}

crate::port::impl_no_directory!(ServedConnector);

/// The profile of `scene`, which holds the pending linking, as a profile and
/// what keeps its folder alive.
fn profile_of(scene: Scene) -> (Profile, Arc<dyn Clock>, ProfileHold) {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let (profile, hold) = scene.into_profile();
    (profile, clock, hold)
}

#[tokio::test]
async fn a_messenger_over_a_profile_shares_the_linking_state_of_that_profile() {
    let mut scene = Scene::linking(Vec::new()).await;
    scene.share_device();
    let (profile, clock, _hold) = profile_of(scene);

    let messenger =
        Messenger::new(ServedConnector(Vec::new()), &profile, clock).expect("messenger");

    assert!(
        messenger.linking().is_the_same_state_as(profile.linking()),
        "one state per profile, not one per messenger"
    );
}

#[tokio::test]
async fn the_receiver_of_a_messenger_over_a_profile_hands_the_pending_reply_to_the_linking_handler()
{
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene.share_device();
    let (profile, clock, _hold) = profile_of(scene);
    let messenger =
        Messenger::new(ServedConnector(vec![blob]), &profile, clock).expect("messenger");
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let roles = NodeRoles::choose(&["/node/a".to_owned()]).expect("roles");
    let mut receiver = messenger
        .publish_inbox(&network, &roles)
        .await
        .expect("inbox published");

    let outcome = receiver.poll().await.expect("polled");

    assert!(
        matches!(outcome, Some(InboxOutcome::Linking(ReplyEvent::Held))),
        "the receiver asked the state the profile holds, which has the pending linking"
    );
    assert!(profile.linking().lock().await.pending().is_some());
}

#[tokio::test]
async fn a_poll_waits_while_another_task_holds_the_linking_state() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let linking = scene.share_device();
    let mut receiver = receiver_of(&scene, &linking, vec![blob]);

    let held = linking.lock().await;
    let blocked = tokio::time::timeout(Duration::from_millis(100), receiver.poll()).await;
    drop(held);
    let released = receiver.poll().await;

    assert!(blocked.is_err(), "the poll is queued behind the holder");
    assert!(
        matches!(released, Ok(Some(InboxOutcome::Linking(ReplyEvent::Held)))),
        "the poll that was dropped while it waited lost no blob"
    );
}

// The intro queue as a second source (rule A1 of ADR 0025 section 2.8.4 and the
// source-aware reader of spec section 4.5.8; card PS-438).

/// A class N node that serves `blobs` from the own intro queue.
struct ServedIntro(Vec<Vec<u8>>);

impl IntroNode for ServedIntro {
    fn send_intro(
        &mut self,
        _device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
        _blob: Vec<u8>,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), crate::error::IntroSendError>> + Send {
        std::future::ready(Err(crate::error::IntroSendError::TicketRefused))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(self.0.clone()))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _names: &IntroBlobNames,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

/// A normal handler that records the source of every blob it is given and
/// answers with a control message.
struct RecordsSources(Arc<std::sync::Mutex<Vec<BlobSource>>>);

impl Opens for RecordsSources {
    fn open(
        &mut self,
        _account: &Account,
        _blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        self.0.lock().unwrap().push(source);
        Ok(Received::Control)
    }
}

/// A receiver whose mailbox holds `mailbox_blobs` and whose intro queue holds
/// `intro_blobs`, with `handler` as its normal handler.
fn two_source_receiver<'p>(
    scene: &'p Scene,
    linking: &OwnLinking,
    (mailbox_blobs, intro_blobs): (Vec<Vec<u8>>, Vec<Vec<u8>>),
    handler: Box<dyn Opens + 'p>,
) -> Receiver<'p, ServedBlobs, ServedIntro> {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let mailbox = scene
        .profile
        .create(&network, clock.as_ref())
        .expect("mailbox");
    let account = scene.profile.device_account().expect("account");
    Receiver::from_parts(
        &scene.profile,
        Arc::new(account),
        (ServedBlobs(mailbox_blobs), ServedIntro(intro_blobs)),
        handler,
        (mailbox, linking.clone()),
    )
}

#[tokio::test]
async fn every_intro_blob_goes_to_the_linking_state_first() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut receiver = two_source_receiver(
        &scene,
        &linking,
        (Vec::new(), vec![blob]),
        Box::new(RecordsSources(Arc::clone(&seen))),
    );

    let outcome = receiver.poll().await.expect("polled");

    assert!(matches!(
        outcome,
        Some(InboxOutcome::Linking(ReplyEvent::Held))
    ));
    assert!(
        seen.lock().unwrap().is_empty(),
        "rule A1 holds for the intro source too"
    );
}

#[tokio::test]
async fn the_normal_handler_is_told_which_source_each_blob_came_from() {
    let scene = Scene::linking(Vec::new()).await;
    let linking = scene.profile.linking().clone();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut receiver = two_source_receiver(
        &scene,
        &linking,
        (vec![vec![1, 2, 3]], vec![vec![4, 5, 6]]),
        Box::new(RecordsSources(Arc::clone(&seen))),
    );

    let from_mailbox = receiver.poll().await.expect("polled");
    let from_intro = receiver.poll().await.expect("polled");
    let nothing_new = receiver.poll().await.expect("polled");

    assert!(matches!(from_mailbox, Some(InboxOutcome::Control)));
    assert!(matches!(from_intro, Some(InboxOutcome::Control)));
    assert!(nothing_new.is_none(), "each blob is tried once per source");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![BlobSource::Mailbox, BlobSource::IntroQueue]
    );
}

// A source that fails does not hide the other one (card PS-438, review F7):
// the intro queue is held by the first intro node only (rule C1), so the node
// that refuses its read can be a node that holds nothing of the mailbox.

/// A class U node whose every read fails.
struct UnreachableMailbox;

impl OwnMailboxNode for UnreachableMailbox {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// A class N node that is not the custodian of the intro queue: it refuses the
/// read with the one answer of a refusal.
struct RefusingIntro;

impl IntroNode for RefusingIntro {
    fn send_intro(
        &mut self,
        _device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
        _blob: Vec<u8>,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), crate::error::IntroSendError>> + Send {
        std::future::ready(Err(crate::error::IntroSendError::TicketRefused))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(DENIED))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _names: &IntroBlobNames,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(DENIED))
    }
}

const DENIED: TransportError =
    TransportError::Rejected(pigeon_proto::mailbox_v1::ErrorCode::Denied);

/// A receiver over any two nodes, with a handler that opens every blob as a
/// control message.
fn receiver_over<'p, N: OwnMailboxNode, I: IntroNode>(
    scene: &'p Scene,
    linking: &OwnLinking,
    nodes: (N, I),
) -> Receiver<'p, N, I> {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let mailbox = scene
        .profile
        .create(&network, clock.as_ref())
        .expect("mailbox");
    let account = scene.profile.device_account().expect("account");
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Receiver::from_parts(
        &scene.profile,
        Arc::new(account),
        nodes,
        Box::new(RecordsSources(seen)),
        (mailbox, linking.clone()),
    )
}

#[tokio::test]
async fn a_mailbox_message_is_read_when_the_intro_node_refuses_the_read() {
    let scene = Scene::linking(Vec::new()).await;
    let linking = scene.profile.linking().clone();
    let mut receiver = receiver_over(
        &scene,
        &linking,
        (ServedBlobs(vec![vec![1, 2, 3]]), RefusingIntro),
    );

    let read = receiver.poll().await.expect("polled");

    assert!(matches!(read, Some(InboxOutcome::Control)));
    // A poll that finds a message in the mailbox returns it before the intro
    // queue is read; the next poll reads the queue and the refusal is kept.
    let nothing_new = receiver.poll().await.expect("polled");
    assert!(nothing_new.is_none());
    assert_eq!(receiver.last_mailbox_error(), None);
    assert_eq!(
        receiver.last_intro_error(),
        Some(&DENIED),
        "the refusal stays visible"
    );
}

#[tokio::test]
async fn receive_reports_the_source_that_failed_at_the_timeout_instead_of_nothing_received() {
    let scene = Scene::linking(Vec::new()).await;
    let linking = scene.profile.linking().clone();
    let mut receiver = receiver_over(&scene, &linking, (ServedBlobs(Vec::new()), RefusingIntro));

    let outcome = receiver
        .receive(Duration::from_millis(30), MIN_RECEIVE_POLL_INTERVAL)
        .await;

    assert_eq!(outcome.err(), Some(SdkError::Transport(DENIED)));
}

#[tokio::test]
async fn a_poll_fails_only_when_both_sources_fail() {
    let scene = Scene::linking(Vec::new()).await;
    let linking = scene.profile.linking().clone();

    let mut both = receiver_over(&scene, &linking, (UnreachableMailbox, RefusingIntro));
    let mut intro_only = receiver_over(
        &scene,
        &linking,
        (UnreachableMailbox, ServedIntro(vec![vec![4, 5, 6]])),
    );
    let mut mailbox_only =
        receiver_over(&scene, &linking, (ServedBlobs(Vec::new()), RefusingIntro));

    assert_eq!(
        both.poll().await.err(),
        Some(SdkError::Transport(TransportError::TimedOut))
    );
    assert_eq!(both.last_mailbox_error(), Some(&TransportError::TimedOut));
    assert_eq!(both.last_intro_error(), Some(&DENIED));
    assert!(matches!(
        intro_only.poll().await,
        Ok(Some(InboxOutcome::Control))
    ));
    assert_eq!(
        intro_only.last_mailbox_error(),
        Some(&TransportError::TimedOut)
    );
    assert!(matches!(mailbox_only.poll().await, Ok(None)));
}
