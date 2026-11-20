// SPDX-License-Identifier: AGPL-3.0-only
//! The world the tests of the new device's linking share: the nodes, the scene, the recording connector and the drafts. The submodules of the parent take them with `use super::*`.

use crate::support;
use crate::support::mailboxes::register_at;
use crate::support::node_process::NodeProcess;
use crate::support::{LinkingHolder, TestProfile};
pub(super) use crate::support::{mailboxes::network, recording_connector::Recording};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::local_protection::MonotonicClock;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_net::directory::RecordKind;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;
use pigeon_sdk::MailboxVault as _;
use pigeon_sdk::directory::DirectoryClient;
use pigeon_sdk::libp2p_node::{ClassU, Libp2pNode};
use pigeon_sdk::linking::{
    CarriedGrant, CodeOrigin, DeviceDraft, DeviceDrafter, DraftError, GrantSender, LinkingState,
    NewDeviceLinking, NodeAddresses, ProvisionedSeed, ReplyEvent, ReplyOutcome, WaitEnd, WaitStep,
    Watch, WipeReason,
};
use pigeon_sdk::port::DirectoryConnector;
use pigeon_sdk::port::OwnMailboxNode as _;
use pigeon_sdk::{Libp2pConnector, LinkingError, SharedVault};
use pigeon_store::own_mailboxes::OwnMailbox;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// The network `public` (`PUBLIC_NETWORK` of `support::mailboxes`) as the hexadecimal the node's `--served-network` flag takes.
pub(super) const NETWORK_HEX: &str = "7075626c6963";
/// The requests a second, and the burst, the test nodes serve to one connection.
pub(super) const REQUESTS_PER_SECOND: &str = "200";
pub(super) use crate::support::existing::{Existing, SEED_TEXT};

/// A node that takes mailboxes and identities of the network, with the extra
/// flags `extra` (none for most tests).
///
/// It serves [`REQUESTS_PER_SECOND`] requests a second to one connection, with a
/// burst of as many (`--requests-per-second`, `--request-burst`, spec section
/// 4.5). The node drops, unanswered, every request of a connection over its
/// bucket (default 10 a second, burst 20), and a connection that closes keeps
/// its bucket parked under its source prefix until the bucket is full again, so
/// the next connection of that prefix takes it over as it was spent; every
/// connection of a test comes from the one loopback prefix. At the test cost the
/// linking, the recovery and their checks send their requests faster than the
/// default bucket refills (`restored_beyond_window` met an unanswered request in
/// one full run of five), so the limit is raised; no test of this module is about
/// the limiter, which has its own tests in `pigeon-node`.
pub(super) fn spawn_node(extra: &[&str]) -> (NodeProcess, String) {
    let mut flags = vec![
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
        "--requests-per-second",
        REQUESTS_PER_SECOND,
        "--request-burst",
        REQUESTS_PER_SECOND,
    ];
    flags.extend_from_slice(extra);
    let node = NodeProcess::spawn_with(&flags);
    let address = node.address();
    (node, address)
}

pub(super) fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// What the test double of the pre-activation keys saw. Each flag is set when
/// the thing it names was dropped.
#[derive(Default)]
pub(super) struct Wiped {
    pub(super) drafts: AtomicUsize,
    pub(super) erase_calls: AtomicUsize,
    pub(super) device_key_dropped: Arc<AtomicBool>,
    pub(super) root_key_dropped: Arc<AtomicBool>,
    pub(super) profile_path: Mutex<Option<PathBuf>>,
    /// The public key of the device key the draft made.
    pub(super) device_key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl Wiped {
    /// Everything the new device made is gone: the profile file with its
    /// mailbox keys, the root key and the device key, after one erase order.
    pub(super) fn assert_everything_made_is_gone(&self) {
        assert_eq!(self.drafts.load(Ordering::SeqCst), 1, "one draft was made");
        assert_eq!(
            self.erase_calls.load(Ordering::SeqCst),
            1,
            "one erase order"
        );
        assert!(
            self.device_key_dropped.load(Ordering::SeqCst),
            "device key dropped"
        );
        assert!(
            self.root_key_dropped.load(Ordering::SeqCst),
            "root key dropped"
        );
        let path = self
            .profile_path
            .lock()
            .unwrap()
            .clone()
            .expect("a profile");
        assert!(!path.exists(), "the profile with its mailbox keys is gone");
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

/// The keys and the profile of the new device before activation. The profile
/// is a real `SQLCipher` database of the test (the stand-in of the in-memory
/// profile the product will use); the device key is real; the root key is the
/// process's one, represented by a probe because it is shared.
pub(super) struct TestDraft {
    public: DeviceAuthPublicKey,
    pub(super) device_key: Option<(DeviceAuthKey, Probe)>,
    pub(super) root_key: Option<Probe>,
    pub(super) profile: Option<TestProfile>,
    pub(super) vault: Option<SharedVault>,
    pub(super) wiped: Arc<Wiped>,
}

impl DeviceDraft for TestDraft {
    fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.public
    }

    fn mailboxes(&self) -> &SharedVault {
        self.vault.as_ref().expect("the draft was erased")
    }

    fn erase(&mut self) {
        self.wiped.erase_calls.fetch_add(1, Ordering::SeqCst);
        self.device_key = None;
        self.root_key = None;
        self.vault = None;
        self.profile = None;
    }
}

pub(super) struct TestDrafter {
    pub(super) wiped: Arc<Wiped>,
}

impl DeviceDrafter for TestDrafter {
    fn draft(&self, _seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        self.wiped.drafts.fetch_add(1, Ordering::SeqCst);
        let key = DeviceAuthKey::generate_for_tests().map_err(|_| DraftError)?;
        let public = key.public_key().map_err(|_| DraftError)?;
        let profile = TestProfile::new();
        *self.wiped.profile_path.lock().unwrap() = Some(profile.database_path());
        *self.wiped.device_key.lock().unwrap() = Some(public);
        let vault = SharedVault::new(profile.vault());
        Ok(Box::new(TestDraft {
            public,
            device_key: Some((key, Probe(Arc::clone(&self.wiped.device_key_dropped)))),
            root_key: Some(Probe(Arc::clone(&self.wiped.root_key_dropped))),
            profile: Some(profile),
            vault: Some(vault),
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
    pub(super) mailbox: OwnMailbox,
    pub(super) _mailbox_profile: TestProfile,
}

impl World {
    pub(super) async fn new() -> Self {
        Self::with_node_flags(&[]).await
    }

    /// A world whose three nodes take the extra flags `extra`.
    pub(super) async fn with_node_flags(extra: &[&str]) -> Self {
        let spawned: Vec<(NodeProcess, String)> = (0..3).map(|_| spawn_node(extra)).collect();
        let addresses: Vec<String> = spawned.iter().map(|(_, address)| address.clone()).collect();
        let nodes = spawned.into_iter().map(|(node, _)| node).collect();
        let existing = Arc::new(Existing::new());
        for address in &addresses {
            publish(
                address,
                RecordKind::IdentityDoc,
                existing.identity_doc.clone(),
            )
            .await;
            publish(
                address,
                RecordKind::DeviceList,
                existing.device_list.clone(),
            )
            .await;
        }
        let profile = TestProfile::new();
        let mailbox = registered_mailbox(&profile, &addresses[1]).await;
        Self {
            _nodes: nodes,
            addresses,
            existing,
            mailbox,
            _mailbox_profile: profile,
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
        Libp2pNode::<ClassU>::connect(&self.addresses[1])
            .await
            .unwrap()
            .fetch(self.mailbox.mailbox_key())
            .await
            .unwrap()
    }
}

/// A new mailbox in `profile`, registered on the node at `address`.
pub(super) async fn registered_mailbox(profile: &TestProfile, address: &str) -> OwnMailbox {
    let vault = profile.vault();
    let mailbox = vault.create(&network(), &SystemClock).unwrap();
    register_at(&vault, &mailbox, address).await;
    mailbox
}

/// Publishes `bytes` as the record of `kind` at the node at `address`, as a
/// device of the account with no profile under test does.
pub(super) async fn publish(address: &str, kind: RecordKind, bytes: Vec<u8>) {
    let sender = support::TestSender::new();
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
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
    pub(super) existing_device: LinkingHolder,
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
        let existing_monotonic = Arc::new(ManualMonotonic::stopped());
        let mut linking = NewDeviceLinking::publish(
            Libp2pConnector,
            &world.addresses[..1],
            Arc::clone(&clock),
            Arc::clone(&monotonic) as Arc<dyn MonotonicClock>,
        )
        .await
        .expect("N0 against the real node");
        let code = linking.code().unwrap().to_text();
        let existing_device = LinkingHolder::new(
            Arc::clone(&clock),
            Arc::clone(&existing_monotonic) as Arc<dyn MonotonicClock>,
        );
        let offer = existing_device
            .lock()
            .await
            .offer(&Libp2pConnector, &code, CodeOrigin::Scanned)
            .await
            .expect("E1 to E7");
        let confirmed = offer.confirm_displayed_match().expect("E8");
        let sender = GrantSender::of_device(
            &world.existing.account.account_id().unwrap(),
            &world.existing.public_key(),
        );
        let grant = WriteGrant::new(
            network(),
            world.mailbox.mailbox_id(),
            world.mailbox.write_key(),
            world.mailbox.registration_version(),
        );
        // A grant of another device is carried too: the reply must use the one
        // whose sender is the device that provisioned, not the first.
        let wrong_write_key = MailboxWriteKey::generate_for_tests().unwrap();
        // The grants are held in the order of their senders, and an all-zero
        // device hash sorts before every real one: the decoy is the first.
        let decoy_sender = GrantSender::from_parts(
            *world.existing.account.account_id().unwrap().as_bytes(),
            [0; 32],
        );
        // The same mailbox with a key the node does not know: a put with it
        // is refused, so a reply that took the decoy would never arrive.
        let decoy_grant = WriteGrant::new(
            network(),
            world.mailbox.mailbox_id(),
            &wrong_write_key,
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
                vec![
                    CarriedGrant::new(decoy_sender, decoy_grant),
                    CarriedGrant::new(sender, grant),
                ],
            )
            .await
            .expect("E9");
        assert_eq!(linking.poll().await, Ok(Watch::Accepted));
        let carried = linking.accepted().expect("accepted").grants();
        assert_eq!(carried.len(), 2, "the decoy and the real grant");
        assert_eq!(carried[0].sender(), &decoy_sender, "the decoy is the first");
        let wiped = Arc::new(Wiped::default());
        let drafter = TestDrafter {
            wiped: Arc::clone(&wiped),
        };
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
        scene.linking.confirm_safety_number().unwrap();
        scene
    }

    pub(super) async fn reply(&mut self) -> Result<ReplyOutcome, LinkingError> {
        self.linking
            .send_reply(&Libp2pConnector, &self.drafter, &self.world.nodes())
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
            .offer(&Libp2pConnector, &self.code, CodeOrigin::Scanned)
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
/// safety number: the point where it would publish the new list (A9).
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
