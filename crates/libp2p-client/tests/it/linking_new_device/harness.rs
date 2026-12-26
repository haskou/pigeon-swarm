// SPDX-License-Identifier: AGPL-3.0-only
//! The world the tests of the new device's linking share: the nodes, the scene, the recording connector and the drafts. The submodules of the parent take them with `use super::*`.

use crate::support;
use crate::support::LinkingHolder;
pub(super) use crate::support::ids::{lower_key, sdk_key};
use crate::support::node_process::NodeProcess;
pub(super) use crate::support::{
    networks::{lower_network, network},
    recording_connector::Recording,
};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::local_protection::MonotonicClock;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;
use pigeon_sdk::LinkingError;
use pigeon_sdk::RecordKind;
use pigeon_sdk::directory::DirectoryClient;
use pigeon_sdk::linking::{
    DeviceDraft, DeviceDrafter, DraftError, DraftMailboxes, LinkingState, NewDeviceLinking,
    NodeAddresses, ProvisionedSeed, ReplyEvent, ReplyOutcome, WaitEnd, WaitStep, Watch, WipeReason,
};
use pigeon_sdk::new_device_draft::MemoryDrafter;
use pigeon_sdk::port::DirectoryConnector;
use pigeon_sdk::port::OwnMailboxNode as _;
use pigeon_store::own_mailboxes::OwnMailbox;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub(super) use crate::support::existing::Existing;

use super::memory_draft::test_drafter;

pub(super) fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// What the tests saw of the pre-activation keys of the new device.
#[derive(Default)]
pub(super) struct Wiped {
    pub(super) drafts: AtomicUsize,
    pub(super) erase_calls: AtomicUsize,
    /// Set when the real draft inside the test's was dropped.
    pub(super) draft_dropped: Arc<AtomicBool>,
    /// The public key of the device key the draft made.
    pub(super) device_key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl Wiped {
    /// Everything the new device made is gone: the draft got one erase order and
    /// was dropped. The unit tests of `new_device_draft` show what the erase of
    /// the real draft removes.
    pub(super) fn assert_everything_made_is_gone(&self) {
        assert_eq!(self.drafts.load(Ordering::SeqCst), 1, "one draft was made");
        assert_eq!(
            self.erase_calls.load(Ordering::SeqCst),
            1,
            "one erase order"
        );
        assert!(self.draft_dropped.load(Ordering::SeqCst), "draft dropped");
    }

    pub(super) fn assert_nothing_was_made(&self) {
        assert_eq!(self.drafts.load(Ordering::SeqCst), 0);
    }
}

/// Sets a flag when it is dropped.
pub(super) struct Probe(pub(super) Arc<AtomicBool>);

impl Drop for Probe {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The real in-memory draft of `MemoryDrafter`, counting its erase orders.
pub(super) struct TestDraft {
    inner: Box<dyn DeviceDraft>,
    _dropped: Probe,
    wiped: Arc<Wiped>,
}

impl DeviceDraft for TestDraft {
    fn device_key(&self) -> pigeon_sdk::DeviceAuthPublicKey {
        self.inner.device_key()
    }

    fn mailboxes(&self) -> &DraftMailboxes {
        self.inner.mailboxes()
    }

    fn erase(&mut self) {
        self.wiped.erase_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.erase();
    }
}

pub(super) struct TestDrafter {
    inner: MemoryDrafter,
    wiped: Arc<Wiped>,
}

impl TestDrafter {
    pub(super) fn new(wiped: Arc<Wiped>) -> Self {
        Self {
            inner: test_drafter(),
            wiped,
        }
    }
}

impl DeviceDrafter for TestDrafter {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        self.wiped.drafts.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner.draft(seed)?;
        *self.wiped.device_key.lock().unwrap() = Some(lower_key(&inner.device_key()));
        Ok(Box::new(TestDraft {
            inner,
            _dropped: Probe(Arc::clone(&self.wiped.draft_dropped)),
            wiped: Arc::clone(&self.wiped),
        }))
    }
}

/// Three real nodes: the first holds the invitation and the new device's own
/// mailboxes, the second holds the existing device's mailbox, and all three
/// serve the account's records.
pub(super) struct World {
    pub(super) _nodes: Vec<NodeProcess>,
    pub(super) addresses: Vec<String>,
    pub(super) existing: Arc<Existing>,
    /// The existing device's monotonic clock, moved by hand.
    pub(super) existing_monotonic: Arc<ManualMonotonic>,
    pub(super) mailbox: OwnMailbox,
}

impl World {
    pub(super) async fn new() -> Self {
        Self::with_node_flags(&[]).await
    }

    /// A world whose three nodes take the extra flags `extra`.
    pub(super) async fn with_node_flags(extra: &[&str]) -> Self {
        let spawned: Vec<(NodeProcess, String)> = (0..3)
            .map(|_| NodeProcess::busy_identities_and_mailboxes_with(extra))
            .collect();
        let addresses: Vec<String> = spawned.iter().map(|(_, address)| address.clone()).collect();
        let nodes = spawned.into_iter().map(|(node, _)| node).collect();
        let existing_monotonic = Arc::new(ManualMonotonic::stopped());
        let existing = Arc::new(
            published_everywhere(
                &addresses,
                Arc::clone(&existing_monotonic) as Arc<dyn MonotonicClock>,
            )
            .await,
        );
        let mailbox = existing.registered_mailbox(&addresses[1]).await;
        Self {
            _nodes: nodes,
            addresses,
            existing,
            existing_monotonic,
            mailbox,
        }
    }

    pub(super) fn nodes(&self) -> NodeAddresses {
        NodeAddresses {
            own_node: self.addresses[0].clone(),
            reply_node: self.addresses[1].clone(),
            directory_nodes: self.addresses.clone(),
        }
    }

    /// Publishes `bytes` as the `DeviceList` on every node.
    pub(super) async fn publish_list(&self, bytes: Vec<u8>) {
        for address in &self.addresses {
            publish(address, RecordKind::DeviceList, bytes.clone()).await;
        }
    }

    /// What the existing device's mailbox holds on the reply node.
    pub(super) async fn reply_mailbox(&self) -> Vec<Vec<u8>> {
        crate::support::connect_own(&self.addresses[1])
            .await
            .unwrap()
            .fetch(self.mailbox.mailbox_key())
            .await
            .unwrap()
    }
}

/// A new existing device, its records served by the node at every address. Its
/// linking state reads the system clock and times the wait on `monotonic`.
pub(super) async fn published_everywhere(
    addresses: &[String],
    monotonic: Arc<dyn MonotonicClock>,
) -> Existing {
    let existing = Existing::published_at(&addresses[0], Arc::new(SystemClock), monotonic).await;
    for address in &addresses[1..] {
        for (kind, bytes) in [
            (RecordKind::IdentityDoc, &existing.identity_doc),
            (RecordKind::DeviceList, &existing.device_list),
        ] {
            publish(address, kind, bytes.clone()).await;
        }
    }
    existing
}

/// Publishes `bytes` as the record of `kind` at the node at `address`, as a
/// device of the account with no profile under test does.
pub(super) async fn publish(address: &str, kind: RecordKind, bytes: Vec<u8>) {
    let sender = support::TestSender::new();
    DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    )
    .publish_record(kind, bytes, sender.permit())
    .await
    .unwrap();
}

/// One linking in progress: both devices, both clocks, and the probes.
pub(super) struct Scene {
    pub(super) world: World,
    pub(super) clock: Arc<dyn Clock>,
    /// The new device's monotonic clock, moved by hand.
    pub(super) monotonic: Arc<ManualMonotonic>,
    pub(super) existing_monotonic: Arc<ManualMonotonic>,
    /// The existing device of [`World::existing`].
    pub(super) existing_device: Arc<Existing>,
    pub(super) linking: NewDeviceLinking<Libp2pConnector>,
    pub(super) code: zeroize::Zeroizing<String>,
    pub(super) wiped: Arc<Wiped>,
    pub(super) drafter: TestDrafter,
}

impl Scene {
    /// The invitation published, offered to and provisioned by the existing
    /// device (one grant for its own mailbox), and accepted by the new device.
    pub(super) async fn accepted() -> Self {
        let world = World::new().await;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let monotonic = Arc::new(ManualMonotonic::stopped());
        let existing_monotonic = Arc::clone(&world.existing_monotonic);
        let existing_device = Arc::clone(&world.existing);
        let mut linking = NewDeviceLinking::publish(
            crate::support::connector(),
            &world.addresses[..1],
            Arc::clone(&clock),
            Arc::clone(&monotonic) as Arc<dyn MonotonicClock>,
        )
        .await
        .expect("N0 against the real node");
        let code = linking.code().unwrap().to_text();
        let offer = existing_device
            .lock()
            .await
            .offer(&crate::support::connector(), &code)
            .await
            .expect("E1 to E7");
        let confirmed = offer.confirm_displayed_match();
        existing_device.send(confirmed).await.expect("E9");
        assert_eq!(linking.poll().await, Ok(Watch::Accepted));
        assert_eq!(linking.carried_grant_count(), 1, "the grant of its mailbox");
        let wiped = Arc::new(Wiped::default());
        let drafter = TestDrafter::new(Arc::clone(&wiped));
        Self {
            world,
            clock,
            monotonic,
            existing_monotonic,
            existing_device,
            linking,
            code,
            wiped,
            drafter,
        }
    }

    pub(super) async fn confirmed() -> Self {
        let mut scene = Self::accepted().await;
        scene.linking.confirm_account_number().unwrap();
        scene
    }

    pub(super) async fn reply(&mut self) -> Result<ReplyOutcome, LinkingError> {
        self.linking
            .send_reply(
                &crate::support::connector(),
                &self.drafter,
                &self.world.nodes(),
            )
            .await
    }

    /// The reply sent: the new device waits for its listing.
    pub(super) async fn replied() -> Self {
        let mut scene = Self::confirmed().await;
        assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
        assert_eq!(scene.linking.state(), LinkingState::Waiting);
        scene
    }

    /// The key the new device made.
    pub(super) fn new_key(&self) -> DeviceAuthPublicKey {
        self.wiped.device_key.lock().unwrap().expect("a draft")
    }

    /// Whether the invitation is closed at the node: the same code is refused.
    pub(super) async fn invitation_is_closed(&self) -> bool {
        let other = LinkingHolder::new(
            Arc::clone(&self.clock),
            Arc::clone(&self.existing_monotonic) as Arc<dyn MonotonicClock>,
        );
        let refused = other
            .lock()
            .await
            .offer(&crate::support::connector(), &self.code)
            .await;
        matches!(
            refused.err(),
            Some(LinkingError::CodeUnknownOrExpired | LinkingError::AlreadyProvisioned)
        )
    }

    /// Nothing the new device received or made is left.
    pub(super) fn assert_wiped(&self) {
        assert_eq!(self.linking.state(), LinkingState::Over);
        assert!(!self.linking.holds_secrets());
        assert_eq!(self.linking.carried_grant_count(), 0);
        assert!(self.linking.accepted().is_none());
        self.wiped.assert_everything_made_is_gone();
    }
}

pub(super) fn ended(step: WaitStep) -> WaitEnd {
    match step {
        WaitStep::Ended(end) => end,
        WaitStep::Waiting => panic!("the wait was expected to end"),
    }
}

pub(super) fn is_waiting(step: &WaitStep) -> bool {
    matches!(step, WaitStep::Waiting)
}

pub(super) fn wiped_for(end: &WaitEnd) -> WipeReason {
    match end {
        WaitEnd::Wiped(reason) => *reason,
        WaitEnd::Linked(_) => panic!("the device was linked, a wipe was expected"),
    }
}

/// The existing device reads its mailbox, holds the reply and confirms the
/// account number: the point where it would publish the new list (A9).
pub(super) async fn existing_holds_the_reply(scene: &mut Scene) {
    let blobs = scene.world.reply_mailbox().await;
    let [blob] = blobs.as_slice() else {
        panic!("one reply expected, got {}", blobs.len());
    };
    let event = scene
        .existing_device
        .lock()
        .await
        .handle_reply_blob(blob)
        .unwrap();
    assert!(matches!(event, ReplyEvent::Held));
}
