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

use pigeon_core::{account::Account, envelope::Envelope, error::CoreError, inbox::Inbox, padding};
use pigeon_crypto::mailbox_write_proof::PutSigner;
use pigeon_crypto::{
    clock::Clock, mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    registration_id::RegistrationId, secret_payload::SecretPayload,
};
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};
use pigeon_store::{error::StoreError, own_mailboxes::OwnMailbox};
use zeroize::Zeroizing;

use crate::{
    error::{SdkError, TransportError},
    linking::{
        InboxOutcome, LinkingError, OwnLinking, ReplyError, ReplyEvent,
        existing::tests::scene::{PASSWORD, ProfileHold, Scene, permanent_key},
        test_support::SEED,
    },
    mailbox_vault::{MailboxVault, SharedVault},
    messenger::{MIN_RECEIVE_POLL_INTERVAL, Messenger, NormalHandler, Receiver},
    node_roles::NodeRoles,
    port::{NodeConnector, OutboundNode, OwnMailboxNode},
    profile::{Profile, ProfileError},
};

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
}

/// The receiver of the account of `scene`, over a mailbox that holds `blobs`
/// and the real inbox as its normal handler.
fn receiver_of(scene: &Scene, linking: &OwnLinking, blobs: Vec<Vec<u8>>) -> Receiver<ServedBlobs> {
    let (inbox, account) = real_inbox(scene);
    receiver_with(scene, linking, blobs, Box::new(inbox), account)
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
    linking: &OwnLinking,
    blobs: Vec<Vec<u8>>,
) -> (Receiver<ServedBlobs>, Arc<AtomicUsize>) {
    let reached = Arc::new(AtomicUsize::new(0));
    let (_inbox, account) = real_inbox(scene);
    let handler = Box::new(OpensEverything(Arc::clone(&reached)));
    (
        receiver_with(scene, linking, blobs, handler, account),
        reached,
    )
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
    linking: &OwnLinking,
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
    Receiver::from_parts(
        ServedBlobs(blobs),
        account,
        handler,
        mailbox,
        linking.clone(),
    )
}

#[tokio::test]
async fn a_blob_that_names_the_pending_identity_and_is_dropped_never_reaches_the_normal_handler() {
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
}

/// Calls `receive` with `interval` on a mailbox that holds nothing and returns
/// the outcome and how many reads reached the node.
async fn receive_with_interval(interval: Duration) -> (Result<InboxOutcome, SdkError>, usize) {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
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
        linking,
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
    // A one-byte reply in a plain ratchet padding (padding version 2) written
    // by `padding::ratchet_header`: the padding is canonical, so the refusal is
    // the reply's.
    let reply = [0xFF_u8];
    let size = padding::ratchet_padded_size(reply.len()).expect("size");
    let mut payload = SecretPayload::with_capacity(size).expect("capacity");
    let header = padding::ratchet_header(reply.len()).expect("header");
    payload.extend_from_slice(&header).expect("header");
    payload.extend_from_slice(&reply).expect("reply");
    payload.pad_with_zeros_to(size).expect("padded");
    let blob = scene.blob_of_payload(&payload);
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

/// A connector whose only node serves `blobs` from its own mailbox and takes no
/// write, for a messenger over a real profile.
struct ServedConnector(Vec<Vec<u8>>);

/// The class N side of [`ServedConnector`]: refuses every write.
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

/// A messenger over the profile of `scene`, which holds the pending linking,
/// and the blobs its node serves. Returns the messenger and the profile's
/// handle on its linking state.
fn messenger_over_the_profile(
    scene: Scene,
    served: Vec<Vec<u8>>,
) -> (Messenger<ServedConnector>, OwnLinking, ProfileHold) {
    let clock = Arc::clone(&scene.clock);
    let (profile, hold) = scene.into_profile();
    let linking = profile.linking().clone();
    let account = crate::DeviceAccount::from_seed_bytes(SEED, RegistrationId::generate())
        .expect("account of the seed");
    let messenger = Messenger::new(
        ServedConnector(served),
        account,
        SharedVault::new(profile),
        clock as Arc<dyn Clock>,
    );
    (messenger, linking, hold)
}

#[tokio::test]
async fn a_messenger_over_a_profile_shares_the_linking_state_of_that_profile() {
    let mut scene = Scene::linking(Vec::new()).await;
    scene.share_device();

    let (messenger, profile_linking, _hold) = messenger_over_the_profile(scene, Vec::new());

    assert!(
        messenger.linking().is_the_same_state_as(&profile_linking),
        "one state per profile, not one per messenger"
    );
}

#[tokio::test]
async fn the_profile_file_stays_locked_while_a_receiver_of_its_messenger_lives() {
    let mut scene = Scene::linking(Vec::new()).await;
    scene.share_device();
    let (messenger, _profile_linking, hold) = messenger_over_the_profile(scene, Vec::new());
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let roles = NodeRoles::choose(&["/node/a".to_owned()]).expect("roles");
    let (receiver, _card) = messenger
        .publish_inbox(&network, &roles)
        .await
        .expect("inbox published");
    drop(messenger);

    let reopened = Profile::open_or_create(
        &hold.database_path(),
        PASSWORD.as_bytes(),
        crate::linking::test_support::SEED,
    );
    assert!(
        matches!(reopened, Err(ProfileError::AlreadyOpen)),
        "the receiver outlived the messenger and the file was free again"
    );

    drop(receiver);
    let reopened = Profile::open_or_create(
        &hold.database_path(),
        PASSWORD.as_bytes(),
        crate::linking::test_support::SEED,
    );
    assert!(reopened.is_ok(), "the file stays locked after the receiver");
}

#[tokio::test]
async fn the_receiver_of_a_messenger_over_a_profile_hands_the_pending_reply_to_the_linking_handler()
{
    let mut scene = Scene::linking(Vec::new()).await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene.share_device();
    let (messenger, profile_linking, _hold) = messenger_over_the_profile(scene, vec![blob]);
    let network = NetworkId::new(b"public".to_vec()).expect("network");
    let roles = NodeRoles::choose(&["/node/a".to_owned()]).expect("roles");
    let (mut receiver, _card) = messenger
        .publish_inbox(&network, &roles)
        .await
        .expect("inbox published");

    let outcome = receiver.poll().await.expect("polled");

    assert!(
        matches!(outcome, Some(InboxOutcome::Linking(ReplyEvent::Held))),
        "the receiver asked the state the profile holds, which has the pending linking"
    );
    assert!(profile_linking.lock().await.pending().is_some());
}

#[tokio::test]
async fn two_messengers_over_two_vaults_that_are_no_profile_each_make_their_own_state() {
    let scene = Scene::linking(Vec::new()).await;
    let clock = Arc::clone(&scene.clock) as Arc<dyn Clock>;
    let [first, second] = [0, 1].map(|_| {
        let account = crate::DeviceAccount::from_seed_bytes(SEED, RegistrationId::generate())
            .expect("account");
        Messenger::new(
            ServedConnector(Vec::new()),
            account,
            SharedVault::new(NoProfileVault),
            Arc::clone(&clock),
        )
    });

    assert!(!first.linking().is_the_same_state_as(second.linking()));
}

/// A vault that is not a profile: it keeps the default `linking`, `None`.
struct NoProfileVault;

impl crate::mailbox_vault::sealed::Sealed for NoProfileVault {}

impl MailboxVault for NoProfileVault {
    fn load(&self, _network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        Ok(None)
    }

    fn create(&self, _network: &NetworkId, _clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        Err(StoreError::OwnMailboxNotStored)
    }

    fn rotate(&self, _mailbox: &OwnMailbox, _clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        Err(StoreError::OwnMailboxNotStored)
    }

    fn registered_version(
        &self,
        _mailbox: &OwnMailbox,
        _node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        Ok(None)
    }

    fn mark_registered(
        &self,
        _mailbox: &OwnMailbox,
        _node_address: &str,
    ) -> Result<(), StoreError> {
        Ok(())
    }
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

/// Compiles only when the future is `Send`, so a task that spawns it on the
/// multi-threaded runtime of a host can hold the lock across its awaits.
fn is_send<T: Send>(_future: &T) {}

#[tokio::test]
async fn the_reads_of_the_messenger_mailbox_are_futures_that_can_be_spawned() {
    let mut scene = Scene::linking(Vec::new()).await;
    let linking = scene.share_device();
    let mut receiver = receiver_of(&scene, &linking, Vec::new());

    is_send(&receiver.poll());
    is_send(&receiver.receive(Duration::from_millis(1), MIN_RECEIVE_POLL_INTERVAL));
    is_send(&linking.lock());
}
