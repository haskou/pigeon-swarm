// SPDX-License-Identifier: AGPL-3.0-only
//! The resend of a `Register` that got no answer, inside the reply of the new
//! device (ADR 0021 section 2.3, "A `Register` that gets no answer"; ADR 0025
//! section 2.8.4): the same signed record on the schedule, nothing for an answer
//! or a fault, nothing after a cancel or past the reply deadline.
//!
//! The doubles answer from a script; the keys, the records and the signatures
//! are real. Every wait is bounded by [`WAIT_LIMIT`], far below the timeout of
//! a mutant run, so a broken resend fails a test instead of hanging it.

use crate::identifiers::{
    DeviceAuthPublicKey as SdkDeviceAuthPublicKey, NetworkId as SdkNetworkId,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::clock::{Timer, timeout};
use pigeon_crypto::{
    clock::Clock, identity_records::identity_doc::VerifiedIdentityDoc,
    local_protection::MonotonicClock,
};
use pigeon_new_device::{
    CancelHandle, RegisterOutcome, ReplyConnector as _, ReplyContext, register_reply_mailboxes,
};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::own_mailboxes::{AcceptedVersion, OwnMailbox};

use super::{
    super::{
        DeviceDraft, DeviceDrafter, DraftMailboxes, NEW_DEVICE_WAIT, ProvisionedSeed,
        REPLY_DEADLINE, ReplyOutcome, WipeReason,
        draft::SdkDraft,
        ports::{RegisteredGrants, SdkReply, sdk_error},
    },
    Scene, addresses,
    scripted::{Received, ScriptedOwnNodes},
};
use crate::{
    error::{SdkError, TransportError},
    linking::{
        LinkingError,
        test_support::{Existing, ManualMonotonic, manual_clock},
    },
    mailbox_vault::{
        MailboxVault, ProvenNode, RegisteredAt as _, RegisteringVault, SendPermit, SharedVault,
    },
    new_device_draft::{MemoryDrafter, ProfileEnvironment},
    port::NodeConnector,
    registration::retry::RetrySchedule,
    test_support::mesh::{Dialled, Mesh},
};

use crate::test_support::seed::NEW_DEVICE_PASSWORD as PASSWORD;
const OWN_NODE: &str = crate::test_profile_net::ADDRESS_ONE;

/// No test of this file waits longer: a mutant that sleeps the schedule of an
/// hour fails here, long before the timeout of its run.
const WAIT_LIMIT: Duration = Duration::from_secs(5);

/// The schedule of the tests: 20 ms, doubling up to 80 ms.
const FAST: RetrySchedule =
    RetrySchedule::new(Duration::from_millis(20), Duration::from_millis(80));

/// A schedule whose first wait only a cancel can shorten.
const FIVE_MINUTES: RetrySchedule =
    RetrySchedule::new(Duration::from_mins(5), Duration::from_mins(5));

/// A schedule whose first wait is far past the reply deadline.
const AN_HOUR: RetrySchedule = RetrySchedule::new(Duration::from_hours(1), Duration::from_hours(1));

fn draft() -> Box<dyn DeviceDraft> {
    let seed =
        crate::test_support::seed::from_provisioning(&[b'a'; 64]).expect("a well-formed seed");
    MemoryDrafter::new(PASSWORD, ProfileEnvironment::for_open())
        .expect("a password that can be set")
        .draft(&ProvisionedSeed::new(&seed))
        .expect("a draft")
}

/// A new device that registers its mailbox for the one network of its account.
struct Registering {
    monotonic: Arc<ManualMonotonic>,
    context: ReplyContext,
    draft: SdkDraft,
    doc: VerifiedIdentityDoc,
}

impl Registering {
    fn new() -> Self {
        Self::over(draft())
    }

    fn over(draft: Box<dyn DeviceDraft>) -> Self {
        Self::of_account(draft, Existing::new)
    }

    /// A new device of an account whose document lists `networks`.
    fn in_networks(networks: &[Vec<u8>]) -> Self {
        Self::of_account(draft(), |clock| {
            Existing::listing_networks(&[b'a'; 64], networks, clock)
        })
    }

    fn of_account(
        draft: Box<dyn DeviceDraft>,
        account: impl FnOnce(&dyn Clock) -> Existing,
    ) -> Self {
        let clock = manual_clock();
        let monotonic = Arc::new(ManualMonotonic::stopped());
        let doc = account(clock.as_ref()).doc;
        let context = ReplyContext {
            clock: clock as Arc<dyn Clock>,
            monotonic: Arc::clone(&monotonic) as Arc<dyn MonotonicClock>,
            timer: Arc::new(TokioTimer),
            cancel: CancelHandle::default(),
        };
        Self {
            monotonic,
            context,
            draft: SdkDraft::new(draft),
            doc,
        }
    }

    /// Registers the mailbox at `nodes`, bounded by [`WAIT_LIMIT`].
    async fn register(
        &self,
        nodes: &impl NodeConnector,
        schedule: RetrySchedule,
    ) -> Result<RegisterOutcome<RegisteredGrants>, LinkingError> {
        let reply = SdkReply::new(nodes);
        timeout(
            &TokioTimer,
            WAIT_LIMIT,
            register_reply_mailboxes(
                &reply.registrar(&self.draft, OWN_NODE),
                self.doc.network_ids(),
                &self.context,
                Duration::ZERO,
                schedule,
            ),
        )
        .await
        .expect("the registration ended within the limit of the test")
        .map_err(sdk_error)
    }

    /// The mailbox of the network as the vault of the draft holds it.
    fn stored(&self) -> OwnMailbox {
        let network = &self.doc.network_ids()[0];
        self.draft
            .mailboxes()
            .load(&SdkNetworkId::from_proto(network.clone()))
            .expect("the vault reads")
            .expect("the mailbox was made")
    }

    fn recorded_version(&self) -> Option<u64> {
        self.draft
            .mailboxes()
            .version_at(&self.stored(), OWN_NODE)
            .expect("the vault reads")
    }
}

fn registered_grants(outcome: Result<RegisterOutcome<RegisteredGrants>, LinkingError>) -> usize {
    match outcome {
        Ok(RegisterOutcome::Registered(grants)) => grants.len(),
        Ok(RegisterOutcome::CutOff(reason)) => panic!("cut off: {reason:?}"),
        Err(error) => panic!("failed: {error}"),
    }
}

fn cut_off_reason(outcome: Result<RegisterOutcome<RegisteredGrants>, LinkingError>) -> WipeReason {
    match outcome {
        Ok(RegisterOutcome::CutOff(reason)) => reason,
        Ok(RegisterOutcome::Registered(_)) => panic!("registered"),
        Err(error) => panic!("failed: {error}"),
    }
}

fn error_of(outcome: Result<RegisterOutcome<RegisteredGrants>, LinkingError>) -> LinkingError {
    match outcome {
        Err(error) => error,
        Ok(RegisterOutcome::Registered(_)) => panic!("registered"),
        Ok(RegisterOutcome::CutOff(reason)) => panic!("cut off: {reason:?}"),
    }
}

fn contents(received: &[Received]) -> Vec<&[u8]> {
    received.iter().map(|record| &record.content[..]).collect()
}

#[tokio::test]
async fn a_register_that_got_no_answer_is_sent_again_with_the_same_record() {
    let scene = Registering::new();
    let nodes = ScriptedOwnNodes::answering(vec![
        Err(TransportError::TimedOut),
        Err(TransportError::request(std::io::Error::other(
            "the stream ended",
        ))),
    ]);

    let grants = registered_grants(scene.register(&nodes, FAST).await);

    assert_eq!(grants, 1);
    let received = nodes.received();
    assert_eq!(received.len(), 3, "two failures and the accepted send");
    let first = contents(&received)[0];
    assert!(
        contents(&received).iter().all(|content| *content == first),
        "every send carries the bytes signed once"
    );
}

#[tokio::test]
async fn a_resend_after_a_lost_answer_rotates_no_key() {
    let scene = Registering::new();
    let nodes = ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)]);

    registered_grants(scene.register(&nodes, FAST).await);

    let received = nodes.received();
    assert!(received.iter().all(|record| record.version == 1));
    assert_eq!(scene.stored().registration_version(), 1, "no rotation");
    assert_eq!(scene.recorded_version(), Some(1), "the accepted version");
}

/// A connection of class U names one network and no account, so the node cannot put the mailboxes
/// of two networks together by their connection.
#[tokio::test]
async fn each_mailbox_is_registered_on_a_connection_of_its_own_network() {
    let (first, second) = (b"n1".to_vec(), b"public".to_vec());
    let scene = Registering::in_networks(&[first.clone(), second.clone()]);
    let nodes: Mesh = Mesh::default();
    nodes.answer_registrations([Err(TransportError::TimedOut)]);

    let grants = registered_grants(scene.register(&nodes, FAST).await);

    assert_eq!(grants, 2);
    let joins = nodes.joins();
    let named: Vec<_> = joins.iter().map(|join| join.network.clone()).collect();
    let in_network = |name: &Vec<u8>| SdkNetworkId::new(name.clone()).unwrap();
    assert_eq!(
        named,
        [in_network(&first), in_network(&first), in_network(&second)],
        "the lost answer is asked for again in the network of its mailbox"
    );
    assert!(joins.iter().all(|join| join.dialled == Dialled::Own));
}

#[tokio::test]
async fn an_answer_or_a_fault_is_reported_after_one_send_and_no_wait() {
    let faults = [
        TransportError::InvalidAddress,
        TransportError::build(std::io::Error::other("no transport")),
        TransportError::connect(std::io::Error::other("no route")),
        TransportError::Proof(pigeon_crypto::mailbox_proof::MailboxProofError::Internal),
        TransportError::Rejected(ErrorCode::QuotaExceeded),
        TransportError::Rejected(ErrorCode::RegistrationClosed),
        TransportError::Rejected(ErrorCode::Invalid),
        TransportError::TimestampRefused { node_time_ms: 1 },
        TransportError::UnexpectedResponse,
        TransportError::DirectoryRefused {
            code: pigeon_proto::directory::ErrorCode::Stale,
            current: None,
        },
    ];
    for fault in faults {
        let scene = Registering::new();
        let nodes = ScriptedOwnNodes::answering(vec![Err(fault.clone())]);

        // A retry would show as a second send.
        let outcome = scene.register(&nodes, FAST).await;

        assert_eq!(error_of(outcome), LinkingError::Transport(fault.clone()));
        assert_eq!(nodes.received().len(), 1, "{fault}");
        assert_eq!(nodes.own_dials(), 1, "{fault}");
        assert_eq!(scene.recorded_version(), None, "{fault}");
    }
}

#[tokio::test]
async fn a_dial_that_fails_when_the_retry_reconnects_ends_the_registration_at_once() {
    let scene = Registering::new();
    let nodes =
        ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)]).failing_dials_from(2);

    let outcome = scene.register(&nodes, FAST).await;

    assert!(matches!(
        error_of(outcome),
        LinkingError::Transport(TransportError::Connect(_))
    ));
    assert_eq!(nodes.received().len(), 1);
    assert_eq!(nodes.own_dials(), 2);
}

#[tokio::test]
async fn only_the_own_node_is_dialled_for_each_resend() {
    let scene = Registering::new();
    let nodes = ScriptedOwnNodes::answering(vec![
        Err(TransportError::TimedOut),
        Err(TransportError::request(std::io::Error::other(
            "the stream ended",
        ))),
    ]);

    registered_grants(scene.register(&nodes, FAST).await);

    assert_eq!(nodes.own_dials(), 3, "the first dial and one per resend");
    assert_eq!(nodes.outbound_dials(), 0, "no class N node is touched");
}

#[tokio::test]
async fn a_denied_after_a_resend_rotates_once_and_sends_the_next_version() {
    let scene = Registering::new();
    let nodes = ScriptedOwnNodes::answering(vec![
        Err(TransportError::TimedOut),
        Err(TransportError::Rejected(ErrorCode::Denied)),
    ]);

    registered_grants(scene.register(&nodes, FAST).await);

    let received = nodes.received();
    let versions: Vec<u64> = received.iter().map(|record| record.version).collect();
    assert_eq!(versions, [1, 1, 2], "the version, its resend, the rotation");
    assert_eq!(received[0].content, received[1].content);
    assert_ne!(received[1].content, received[2].content);
    assert_eq!(scene.stored().registration_version(), 2);
    assert_eq!(scene.recorded_version(), Some(2));
}

#[tokio::test]
async fn a_node_that_denies_the_rotated_version_too_refuses_the_registration() {
    let scene = Registering::new();
    let denied = || Err(TransportError::Rejected(ErrorCode::Denied));
    let nodes = ScriptedOwnNodes::answering(vec![denied(), denied()]);

    let outcome = scene.register(&nodes, FAST).await;

    assert_eq!(error_of(outcome), LinkingError::MailboxRegistrationRefused);
    assert_eq!(nodes.received().len(), 2, "no third version is made");
    assert_eq!(scene.stored().registration_version(), 2);
}

#[tokio::test]
async fn a_quota_exceeded_on_the_rotated_version_is_reported_and_never_rotates_again() {
    let scene = Registering::new();
    let nodes = ScriptedOwnNodes::answering(vec![
        Err(TransportError::Rejected(ErrorCode::Denied)),
        Err(TransportError::Rejected(ErrorCode::QuotaExceeded)),
    ]);

    let outcome = scene.register(&nodes, FAST).await;

    assert_eq!(
        error_of(outcome),
        LinkingError::Transport(TransportError::Rejected(ErrorCode::QuotaExceeded))
    );
    assert_eq!(nodes.received().len(), 2, "no resend, no third version");
    assert_eq!(scene.stored().registration_version(), 2);
}

#[tokio::test]
async fn a_cancel_wakes_the_wait_and_the_registration_ends_without_a_new_dial() {
    let scene = Registering::new();
    let cancel = scene.context.cancel.clone();
    // The cancel comes while the first wait (5 minutes) is asleep.
    let nodes = ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)])
        .after_first_register(move || {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                TokioTimer.sleep(Duration::from_millis(50)).await;
                cancel.cancel();
            });
        });

    let outcome = scene.register(&nodes, FIVE_MINUTES).await;

    assert_eq!(cut_off_reason(outcome), WipeReason::Cancelled);
    assert_eq!(nodes.received().len(), 1);
    assert_eq!(nodes.own_dials(), 1, "no dial after the wake");
}

#[tokio::test]
async fn nothing_is_sent_once_a_cut_off_passed() {
    let cases = [
        (Duration::ZERO, true, WipeReason::Cancelled),
        (NEW_DEVICE_WAIT, false, WipeReason::Deadline),
        (
            REPLY_DEADLINE + Duration::from_nanos(1),
            false,
            WipeReason::ReplyTooLate,
        ),
    ];
    for (elapsed, cancelled, expected) in cases {
        let scene = Registering::new();
        scene.monotonic.advance(elapsed);
        if cancelled {
            scene.context.cancel.cancel();
        }
        let nodes = ScriptedOwnNodes::answering(Vec::new());

        let outcome = scene.register(&nodes, FAST).await;

        assert_eq!(cut_off_reason(outcome), expected);
        assert!(nodes.received().is_empty(), "{expected:?}: no send");
    }
}

#[tokio::test]
async fn a_wait_that_would_end_after_the_deadline_is_not_started() {
    let scene = Registering::new();
    let nodes = ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)]);

    // The wait of an hour is far past the deadline: it is not slept.
    let outcome = scene.register(&nodes, AN_HOUR).await;

    assert_eq!(
        error_of(outcome),
        LinkingError::Transport(TransportError::TimedOut),
        "the last no-answer failure"
    );
    assert_eq!(nodes.received().len(), 1);
    assert_eq!(nodes.own_dials(), 1);
}

#[tokio::test]
async fn a_wait_that_ends_exactly_at_the_deadline_is_started_and_one_past_it_is_not() {
    let wait = FAST_FIRST_WAIT;
    let scene = Registering::new();
    scene.monotonic.advance(REPLY_DEADLINE.saturating_sub(wait));
    let nodes = ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)]);
    assert_eq!(registered_grants(scene.register(&nodes, FAST).await), 1);
    assert_eq!(
        nodes.received().len(),
        2,
        "exactly at the deadline is in time"
    );

    let scene = Registering::new();
    scene
        .monotonic
        .advance(REPLY_DEADLINE.saturating_sub(wait) + Duration::from_nanos(1));
    let nodes = ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)]);
    let outcome = scene.register(&nodes, FAST).await;
    assert_eq!(
        error_of(outcome),
        LinkingError::Transport(TransportError::TimedOut)
    );
    assert_eq!(nodes.received().len(), 1, "one nanosecond past it is late");
}

/// The first wait of [`FAST`].
const FAST_FIRST_WAIT: Duration = Duration::from_millis(20);

#[tokio::test]
async fn the_resends_keep_the_schedule_even_when_the_stream_ends_at_once() {
    let scene = Registering::new();
    let ended = || {
        Err(TransportError::request(std::io::Error::other(
            "the stream ended",
        )))
    };
    let nodes = ScriptedOwnNodes::answering(vec![ended(), ended()]);

    registered_grants(scene.register(&nodes, FAST).await);

    let received = nodes.received();
    let first_gap = received[1]
        .at
        .duration_since(received[0].at)
        .expect("in order");
    let second_gap = received[2]
        .at
        .duration_since(received[1].at)
        .expect("in order");
    assert!(first_gap >= Duration::from_millis(20), "{first_gap:?}");
    assert!(second_gap >= Duration::from_millis(40), "{second_gap:?}");
}

/// A vault that refuses the permit of the second send only, as a profile does
/// for a device its account removed meanwhile (ADR 0027 section 2.4). The
/// vaults of a linking never refuse, so this double stands for the profile that
/// a later reuse of the retry works with.
struct RefusesTheSecondSend {
    inner: SharedVault,
    asked: AtomicUsize,
}

impl MailboxVault for RefusesTheSecondSend {
    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        if self.asked.fetch_add(1, Ordering::SeqCst) == 1 {
            return Err(SdkError::OwnDeviceRemoved);
        }
        self.inner.refuse_when_removed()
    }

    fn load(
        &self,
        network: &SdkNetworkId,
    ) -> Result<Option<OwnMailbox>, pigeon_store::error::StoreError> {
        self.inner.load(network)
    }

    fn create(
        &self,
        network: &SdkNetworkId,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, pigeon_store::error::StoreError> {
        self.inner.create(network, clock)
    }

    fn rotate(
        &self,
        mailbox: &OwnMailbox,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, pigeon_store::error::StoreError> {
        self.inner.rotate(mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, pigeon_store::error::StoreError> {
        self.inner.registered_version(mailbox, node_peer_id)
    }
}

impl RegisteringVault for RefusesTheSecondSend {
    fn mark_registered(
        &self,
        mailbox: &OwnMailbox,
        node: &ProvenNode,
    ) -> Result<(), pigeon_store::error::StoreError> {
        self.inner.mark_registered(mailbox, node)
    }

    fn move_registered(
        &self,
        mailbox: &OwnMailbox,
        node: &ProvenNode,
    ) -> Result<(), pigeon_store::error::StoreError> {
        self.inner.move_registered(mailbox, node)
    }
}

/// The draft of a device whose vault is [`RefusesTheSecondSend`].
struct RemovedMeanwhile {
    mailboxes: DraftMailboxes,
    device_key: SdkDeviceAuthPublicKey,
    _keys: Box<dyn DeviceDraft>,
}

impl DeviceDraft for RemovedMeanwhile {
    fn device_key(&self) -> SdkDeviceAuthPublicKey {
        self.device_key
    }

    fn mailboxes(&self) -> &DraftMailboxes {
        &self.mailboxes
    }

    fn erase(&mut self) {}
}

#[tokio::test]
async fn a_device_removed_while_the_retry_waits_sends_no_more() {
    let keys = draft();
    let vault = SharedVault::new(RefusesTheSecondSend {
        inner: keys.mailboxes().vault().clone(),
        asked: AtomicUsize::new(0),
    });
    let device_key = keys.device_key();
    let scene = Registering::over(Box::new(RemovedMeanwhile {
        mailboxes: DraftMailboxes::new(vault),
        device_key,
        _keys: keys,
    }));
    let nodes = ScriptedOwnNodes::answering(vec![Err(TransportError::TimedOut)]);

    let outcome = scene.register(&nodes, FAST).await;

    assert_eq!(error_of(outcome), LinkingError::NewDeviceKeys);
    assert_eq!(
        nodes.received().len(),
        1,
        "the permit is asked for every send"
    );
}

/// A `send_reply` over the scripted node: R3 is served, the keys are real.
async fn confirmed_scene_and_nodes(nodes: ScriptedOwnNodes) -> (Scene, ScriptedOwnNodes) {
    let scene = Scene::confirmed().await;
    let list = scene.existing.device_list.clone();
    (scene, nodes.serving_list(list))
}

#[tokio::test]
async fn a_cancel_while_the_register_waits_wipes_the_linking() {
    let (mut scene, nodes) = confirmed_scene_and_nodes(ScriptedOwnNodes::answering(vec![Err(
        TransportError::TimedOut,
    )]))
    .await;
    let cancel = scene.linking.cancel_handle();
    let cancelled = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&cancelled);
    let nodes = nodes.after_first_register(move || {
        let cancel = cancel.clone();
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            TokioTimer.sleep(Duration::from_millis(50)).await;
            seen.store(true, Ordering::SeqCst);
            cancel.cancel();
        });
    });
    let drafter = MemoryDrafter::new(PASSWORD, ProfileEnvironment::for_open())
        .expect("a password that can be set");

    let outcome = timeout(
        &TokioTimer,
        WAIT_LIMIT,
        scene.linking.send_reply(&nodes, &drafter, &addresses()),
    )
    .await
    .expect("the reply ended within the limit of the test");

    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Cancelled)));
    assert!(cancelled.load(Ordering::SeqCst));
    assert!(!scene.linking.holds_secrets());
    assert_eq!(nodes.received().len(), 1);
}

#[tokio::test]
async fn a_quota_exceeded_on_the_register_is_reported_and_the_linking_stays_accepted() {
    let quota = TransportError::Rejected(ErrorCode::QuotaExceeded);
    let (mut scene, nodes) =
        confirmed_scene_and_nodes(ScriptedOwnNodes::answering(vec![Err(quota.clone())])).await;
    let drafter = MemoryDrafter::new(PASSWORD, ProfileEnvironment::for_open())
        .expect("a password that can be set");

    let outcome = timeout(
        &TokioTimer,
        WAIT_LIMIT,
        scene.linking.send_reply(&nodes, &drafter, &addresses()),
    )
    .await
    .expect("the reply ended within the limit of the test");

    assert_eq!(outcome, Err(LinkingError::Transport(quota)));
    assert_eq!(nodes.received().len(), 1, "no retry on this schedule");
    assert_eq!(scene.linking.state(), super::super::LinkingState::Accepted);
}
