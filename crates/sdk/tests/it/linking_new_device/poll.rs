// SPDX-License-Identifier: AGPL-3.0-only
//! The poll of the invitation: a cancel during it and a register the node drops.

use crate::support::ids::sdk_key;
use pigeon_crypto::clock::Timer;
use pigeon_platform::timer::TokioTimer;
use pigeon_sdk::linking::Withdrawal;

use super::*;
use crate::support::node_process::NodeProcess;

/// A connector to the real node whose queue reads count themselves and run a
/// hook, to play a cancel that arrives while the read is in flight.
struct ReadingLinks {
    reads: Arc<AtomicUsize>,
    on_read: Arc<dyn Fn() + Send + Sync>,
}

/// One connection of [`ReadingLinks`].
struct ReadingLink {
    inner: <Libp2pConnector as LinkingConnector>::Node,
    reads: Arc<AtomicUsize>,
    on_read: Arc<dyn Fn() + Send + Sync>,
}

impl LinkingConnector for ReadingLinks {
    type Node = ReadingLink;

    async fn connect_linking(&self, address: &str) -> Result<ReadingLink, TransportError> {
        Ok(ReadingLink {
            inner: Libp2pConnector.connect_linking(address).await?,
            reads: Arc::clone(&self.reads),
            on_read: Arc::clone(&self.on_read),
        })
    }
}

impl LinkingNode for ReadingLink {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        self.inner.publish_linking_bundle(bundle).await
    }

    async fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        self.inner.fetch_linking_bundle(account_id).await
    }

    async fn close_linking(&mut self, identity: &TemporaryIdentity) -> Result<(), TransportError> {
        self.inner.close_linking(identity).await
    }

    async fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: pigeon_sdk::port::SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        self.inner.reserve_linking_intro(bundle, permit).await
    }

    async fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: pigeon_sdk::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.inner
            .put_linking_intro(bundle, ticket, blob, permit)
            .await
    }

    async fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        (self.on_read)();
        self.inner.read_linking_intro(identity).await
    }

    async fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        self.inner.confirm_linking_intro(identity, names).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_before_the_poll_reads_nothing() {
    let world = World::new().await;
    let reads = Arc::new(AtomicUsize::new(0));
    let connector = ReadingLinks {
        reads: Arc::clone(&reads),
        on_read: Arc::new(|| {}),
    };
    let mut linking = NewDeviceLinking::publish(
        connector,
        &world.addresses[..1],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    )
    .await
    .unwrap();
    linking.cancel_handle().cancel();
    assert_eq!(
        linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Confirmed))
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0, "the queue was not read");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_that_arrives_while_the_queue_is_read_accepts_nothing() {
    let world = World::new().await;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let existing_monotonic = Arc::new(ManualMonotonic::stopped());
    let handle: Arc<Mutex<Option<CancelHandle>>> = Arc::default();
    let hook_handle = Arc::clone(&handle);
    let connector = ReadingLinks {
        reads: Arc::default(),
        on_read: Arc::new(move || {
            if let Some(handle) = hook_handle.lock().unwrap().as_ref() {
                handle.cancel();
            }
        }),
    };
    let mut linking = NewDeviceLinking::publish(
        connector,
        &world.addresses[..1],
        Arc::clone(&clock),
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    )
    .await
    .unwrap();
    *handle.lock().unwrap() = Some(linking.cancel_handle());
    let code = linking.code().unwrap().to_text();
    let existing_device = LinkingHolder::new(
        Arc::clone(&clock),
        existing_monotonic as Arc<dyn MonotonicClock>,
    );
    let offer = existing_device
        .lock()
        .await
        .offer(&Libp2pConnector, &code)
        .await
        .expect("E1 to E7");
    let confirmed = offer.confirm_displayed_match();
    let sender = GrantSender::of_device(
        &world.existing.account.account_id().unwrap(),
        &sdk_key(&world.existing.public_key()),
    );
    let grant = WriteGrant::new(
        lower_network(),
        world.mailbox.mailbox_id(),
        world.mailbox.write_key(),
        world.mailbox.registration_version(),
    );
    let (_profile_directory, profile, authorization) =
        support::confirmed_profile_for_seed(SEED_TEXT);
    existing_device
        .lock()
        .await
        .send(
            confirmed,
            authorization,
            &profile,
            &world.existing.own(),
            vec![CarriedGrant::new(sender, grant)],
        )
        .await
        .expect("E9");
    assert_eq!(
        linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Confirmed))
    );
    assert!(!linking.holds_secrets());
    assert!(linking.accepted().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_during_the_poll_wipes_and_withdraws_the_invitation() {
    let world = World::new().await;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut linking = NewDeviceLinking::publish(
        Libp2pConnector,
        &world.addresses[..1],
        Arc::clone(&clock),
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    )
    .await
    .unwrap();
    let code = linking.code().unwrap().to_text();
    linking.cancel_handle().cancel();
    assert_eq!(
        linking.poll().await,
        Ok(Watch::Cancelled(Withdrawal::Confirmed))
    );
    assert_eq!(linking.state(), LinkingState::Over);
    let existing = LinkingHolder::new(
        clock,
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    );
    let refused = existing.lock().await.offer(&Libp2pConnector, &code).await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}

/// The pause between two sends of the record that the node dropped.
const REFILL_RETRY: Duration = Duration::from_millis(100);
/// The rate the node is started with: one token every 4 s. The second `Register`
/// is dropped only while the bucket is empty, so this is how long a stall of the
/// host may delay it before the test would see an accepted record (the clock
/// rule leaves a test no real clock to measure the delay with).
const REGISTERS_PER_HOUR: &str = "900";
/// A guard against a hang, not a pace: a token comes back within 4 s, so the
/// sends span about that long; the 100 ms pauses of 150 attempts last over 15 s.
const REFILL_ATTEMPTS: usize = 150;

fn signed_record() -> MailboxRegistration {
    MailboxRegistration::sign(
        &pigeon_crypto::mailbox_key::MailboxKey::generate_for_tests().unwrap(),
        1,
        &MailboxWriteKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap(),
    )
    .unwrap()
}

/// A `Register` that the node drops unanswered (the source prefix is over its
/// rate; ADR 0021 section 2.3, "A `Register` that gets no answer") ends on the
/// client as a failed request or a time-out, which is exactly what the resend
/// of the reply retries. The same record sent again on a new connection once
/// the bucket refilled is accepted, with no second signature.
#[tokio::test(flavor = "multi_thread")]
async fn a_register_the_node_drops_ends_as_no_answer_and_the_same_record_is_accepted_later() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes_with(&[
        "--register-burst-per-prefix",
        "1",
        "--registers-per-hour-per-prefix",
        REGISTERS_PER_HOUR,
    ]);
    let sender = support::TestSender::new();
    let held_back = signed_record();
    let mut node = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    node.register(&signed_record(), sender.permit())
        .await
        .unwrap();

    let dropped = node.register(&held_back, sender.permit()).await;

    assert!(
        matches!(
            dropped,
            Err(TransportError::Request(_) | TransportError::TimedOut)
        ),
        "the dropped Register ends with no answer, got {dropped:?}"
    );
    // The bucket refills one token every 4 s: the record is sent again, on a new
    // connection each time, until the node accepts it.
    for attempt in 1..=REFILL_ATTEMPTS {
        let mut again = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
        let answer = again.register(&held_back, sender.permit()).await;
        if answer.is_ok() {
            return;
        }
        assert!(
            attempt < REFILL_ATTEMPTS,
            "the same record is accepted once the prefix has a token, not after {REFILL_ATTEMPTS} sends: {answer:?}"
        );
        TokioTimer.sleep(REFILL_RETRY).await;
    }
}
