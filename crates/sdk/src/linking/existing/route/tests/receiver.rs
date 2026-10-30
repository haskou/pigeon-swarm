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

use pigeon_core::{
    account::Account, envelope::Envelope, error::CoreError, inbox::Inbox,
    padding::PADDED_PLAINTEXT_BYTES,
};
use pigeon_crypto::{
    clock::Clock, mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    registration_id::RegistrationId, secret_payload::SecretPayload,
};
use pigeon_proto::identity_records::NetworkId;
use zeroize::Zeroizing;

use crate::{
    error::{SdkError, TransportError},
    linking::{
        InboxOutcome, LinkingError, ReplyEvent,
        existing::tests::scene::{Scene, permanent_key},
        test_support::SEED,
    },
    mailbox_vault::MailboxVault as _,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, NormalHandler, Receiver},
    port::OwnMailboxNode,
};

/// A node that serves the same blobs on every read.
struct ServedBlobs(Vec<Vec<u8>>);

impl OwnMailboxNode for ServedBlobs {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(self.0.clone()))
    }
}

/// The receiver of the account of `scene`, over a mailbox that holds `blobs`
/// and the real inbox as its normal handler.
fn receiver_of(scene: &Scene, blobs: Vec<Vec<u8>>) -> Receiver<ServedBlobs> {
    let (inbox, account) = real_inbox(scene);
    receiver_with(scene, blobs, Box::new(inbox), account)
}

/// A normal handler that opens every blob it is given and counts them: it
/// sees whether a blob reached the normal handler at all, which the real inbox
/// cannot show for a blob it refuses (a message of the temporary identity can
/// only be sealed with that identity's private key, which only the new device
/// holds).
struct OpensEverything(Arc<AtomicUsize>);

impl NormalHandler for OpensEverything {
    fn open(&mut self, _account: &Account, _blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Zeroizing::new(b"opened by the normal handler".to_vec()))
    }
}

/// A receiver whose normal handler is [`OpensEverything`], and the count of
/// the blobs that reached it.
fn counting_receiver_of(
    scene: &Scene,
    blobs: Vec<Vec<u8>>,
) -> (Receiver<ServedBlobs>, Arc<AtomicUsize>) {
    let reached = Arc::new(AtomicUsize::new(0));
    let (_inbox, account) = real_inbox(scene);
    let handler = Box::new(OpensEverything(Arc::clone(&reached)));
    (receiver_with(scene, blobs, handler, account), reached)
}

fn real_inbox(scene: &Scene) -> (Inbox, Arc<Account>) {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let account =
        Account::from_seed_bytes(SEED, RegistrationId::generate()).expect("account of the seed");
    let (inbox, _bundle) = Inbox::publish(&account, clock).expect("inbox");
    (inbox, Arc::new(account))
}

fn receiver_with(
    scene: &Scene,
    blobs: Vec<Vec<u8>>,
    handler: Box<dyn NormalHandler>,
    account: Arc<Account>,
) -> Receiver<ServedBlobs> {
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let mailbox = scene
        .profile
        .create(&network, clock.as_ref())
        .expect("mailbox");
    Receiver::from_parts(ServedBlobs(blobs), account, handler, mailbox)
}

#[tokio::test]
async fn a_blob_that_names_the_pending_identity_and_is_dropped_never_reaches_the_normal_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let (mut receiver, reached) = counting_receiver_of(&scene, vec![blob]);

    let outcome = receiver.poll(&mut scene.device).await.expect("polled");

    assert!(
        matches!(outcome, Some(InboxOutcome::Linking(ReplyEvent::Dropped))),
        "the handler's drop is the end of the blob"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the normal handler must not see a blob that names the pending identity"
    );
    assert!(scene.device.pending().is_some(), "the wait goes on");
}

#[tokio::test]
async fn the_same_blob_with_no_linking_pending_reaches_the_normal_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let mut blob = scene.confirmed_blob(&permanent_key(), &[]);
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let (mut receiver, reached) = counting_receiver_of(&scene, vec![blob]);
    scene.device.cancel_pending();

    let outcome = receiver.poll(&mut scene.device).await.expect("polled");

    assert!(matches!(outcome, Some(InboxOutcome::Message(_))));
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "control: without a pending linking the blob is the normal handler's"
    );
}

#[tokio::test]
async fn a_reply_that_names_the_pending_identity_is_held_by_the_linking_handler() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let (mut receiver, reached) = counting_receiver_of(&scene, vec![blob]);

    let outcome = receiver.poll(&mut scene.device).await.expect("polled");

    assert!(matches!(
        outcome,
        Some(InboxOutcome::Linking(ReplyEvent::Held))
    ));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_blob_of_another_sender_goes_to_the_normal_handler_and_is_skipped_there() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut other = Envelope::decode(&blob).expect("envelope");
    other.sender_identity = scene
        .existing
        .account
        .identity()
        .expect("identity")
        .public_key()
        .expect("key");
    let mut receiver = receiver_of(&scene, vec![other.encode()]);

    let outcome = receiver.poll(&mut scene.device).await.expect("polled");

    assert!(
        outcome.is_none(),
        "the normal handler saw the blob, could not open it and skipped it"
    );
    assert!(scene.device.pending().is_some(), "the linking is untouched");
}

#[tokio::test]
async fn receive_returns_the_linking_outcome_of_the_blob_it_found() {
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut receiver = receiver_of(&scene, vec![blob]);

    let outcome = receiver
        .receive(
            Duration::from_secs(5),
            MIN_RECEIVE_POLL_INTERVAL,
            &mut scene.device,
        )
        .await
        .expect("received");

    assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
}

#[tokio::test]
async fn receive_times_out_when_the_mailbox_holds_nothing_for_anybody() {
    let mut scene = Scene::linking(Vec::new()).await;
    let mut receiver = receiver_of(&scene, Vec::new());

    let outcome = receiver
        .receive(
            Duration::from_millis(30),
            MIN_RECEIVE_POLL_INTERVAL,
            &mut scene.device,
        )
        .await;

    assert!(matches!(outcome, Err(SdkError::NothingReceived)));
}

/// A node that counts the reads it is asked for and serves nothing.
struct CountedReads(Arc<AtomicUsize>);

impl OwnMailboxNode for CountedReads {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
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
}

/// Calls `receive` with `interval` on a mailbox that holds nothing and returns
/// the outcome and how many reads reached the node.
async fn receive_with_interval(interval: Duration) -> (Result<InboxOutcome, SdkError>, usize) {
    let mut scene = Scene::linking(Vec::new()).await;
    let (inbox, account) = real_inbox(&scene);
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let mailbox = scene
        .profile
        .create(&network, clock.as_ref())
        .expect("mailbox");
    let reads = Arc::new(AtomicUsize::new(0));
    let mut receiver = Receiver::from_parts(
        CountedReads(Arc::clone(&reads)),
        account,
        Box::new(inbox),
        mailbox,
    );

    let outcome = receiver
        .receive(Duration::from_millis(30), interval, &mut scene.device)
        .await;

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
    let size = PADDED_PLAINTEXT_BYTES[0];
    let mut payload = SecretPayload::with_capacity(size).expect("capacity");
    payload.extend_from_slice(&[1]).expect("version");
    payload
        .extend_from_slice(&1_u32.to_be_bytes())
        .expect("length");
    payload.extend_from_slice(&[0xFF]).expect("reply");
    payload.pad_with_zeros_to(size).expect("padded");
    let blob = scene.blob_of_payload(&payload);
    let mut receiver = receiver_of(&scene, vec![blob]);

    let outcome = receiver.poll(&mut scene.device).await;

    assert!(matches!(
        outcome,
        Err(SdkError::Linking(LinkingError::ReplyUnreadable(_)))
    ));
    assert!(scene.device.pending().is_none());
}
