// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's linking on the real wire (PS-696, ADR 0025 sections 2.8.3
//! to 2.8.5, ADR 0021 section 2.7): the `sdk` against real `pigeon-node`
//! binaries over TCP on the loopback address. The seed, the records, the
//! temporary identity, the libsignal sessions, the mailbox registrations, the
//! `DeviceList` and the node's checks are the real ones. The existing device
//! is the real `ExistingDevice`, including step 4 of its side (A9,
//! `ExistingDevice::apply_reply`: the new `DeviceList` and the grants); the
//! tests that need a list the existing device did not sign sign and publish it
//! with the account's keys, which any device that holds the seed can do.
//!
//! The monotonic clock of the new device is moved by hand, so the 12 minutes
//! of the wait and the 10 minutes of the reply do not run in real time. Every
//! profile and drafter derives at the test cost of ADR 0002 section 2.3 (holder
//! SL-HOLD-DOUBLES), so the module runs outside the `argon2-heavy` group; the
//! one test whose race window is the Argon2id run
//! (`memory_draft::race`) keeps the product cost and the group.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; each test awaits them once, on the test's own stack"
)]

mod activation_tail;
mod memory_draft;
mod observer;
mod refused;
mod restored_beyond_window;
use crate::support;

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_core::{
    account::Account,
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    registration::network_ids,
};
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{temporary::TemporaryIdentity, verified::VerifiedLinkingBundle},
    },
    local_protection::MonotonicClock,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    seed::Seed,
    write_grant::WriteGrant,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_v1::{IntroBlobNames, IntroTicket, LinkingBundleBytes},
};
use pigeon_sdk::{
    DeviceAccount, Libp2pConnector, LinkingError, MailboxVault, Profile, SharedVault,
    directory::{DirectoryClient, ServedDeviceList},
    error::TransportError,
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CancelHandle, CarriedGrant, CodeOrigin, DeviceDraft, DeviceDrafter, DraftError,
        GrantSender, LinkingState, NEW_DEVICE_WAIT, NewDeviceLinking, NodeAddresses, OwnDevice,
        ProvisionedSeed, REPLY_DEADLINE, ReplyEvent, ReplyOutcome, StepFour, WaitEnd, WaitStep,
        Watch, WipeReason,
    },
    port::{DirectoryConnector, LinkingConnector, LinkingNode, NodeConnector, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;
use support::{LinkingHolder, TestProfile, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// The requests a second, and the burst, the test nodes serve to one connection.
const REQUESTS_PER_SECOND: &str = "200";
const SEED_TEXT: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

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
fn spawn_node(extra: &[&str]) -> (NodeProcess, String) {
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

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// What the test double of the pre-activation keys saw. Each flag is set when
/// the thing it names was dropped.
#[derive(Default)]
struct Wiped {
    drafts: AtomicUsize,
    erase_calls: AtomicUsize,
    device_key_dropped: Arc<AtomicBool>,
    root_key_dropped: Arc<AtomicBool>,
    profile_path: Mutex<Option<PathBuf>>,
    /// The public key of the device key the draft made.
    device_key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl Wiped {
    /// Everything the new device made is gone: the profile file with its
    /// mailbox keys, the root key and the device key, after one erase order.
    fn assert_everything_made_is_gone(&self) {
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

    fn assert_nothing_was_made(&self) {
        assert_eq!(self.drafts.load(Ordering::SeqCst), 0);
    }
}

/// Sets a flag when it is dropped.
struct Probe(Arc<AtomicBool>);

impl Drop for Probe {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The keys and the profile of the new device before activation. The profile
/// is a real `SQLCipher` database of the test (the stand-in of the in-memory
/// profile the product will use); the device key is real; the root key is the
/// process's one, represented by a probe because it is shared.
struct TestDraft {
    public: DeviceAuthPublicKey,
    device_key: Option<(DeviceAuthKey, Probe)>,
    root_key: Option<Probe>,
    profile: Option<TestProfile>,
    vault: Option<SharedVault>,
    wiped: Arc<Wiped>,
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

struct TestDrafter {
    wiped: Arc<Wiped>,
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

/// The existing device: the account's seed, its first device and the records
/// it signed.
struct Existing {
    /// The seed the account is derived from: the test reads the served lists
    /// of the account as a holder of the seed with no profile does.
    seed_text: [u8; 64],
    account: Account,
    /// The same account as the handle the SDK operations take.
    handle: DeviceAccount,
    device_key: DeviceAuthKey,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    verified_doc: VerifiedIdentityDoc,
    verified_list: VerifiedDeviceList,
}

impl Existing {
    fn new() -> Self {
        Self::with_seed(SEED_TEXT)
    }

    /// The first device of the account of `seed_text`, with the records it
    /// signed.
    fn with_seed(seed_text: &[u8; 64]) -> Self {
        let registration_id = RegistrationId::generate();
        let account = Account::from_seed_bytes(seed_text, registration_id).unwrap();
        let handle = DeviceAccount::from_seed_bytes(seed_text, registration_id).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let networks = network_ids(&[NETWORK.to_vec()]).unwrap();
        let records = support::first_records(&account, &device_key, networks, &SystemClock);
        let verified_doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().unwrap(),
            None,
            None,
        )
        .unwrap();
        let verified_list =
            VerifiedDeviceList::verify(&records.device_list, verified_doc.keys(), None).unwrap();
        Self {
            seed_text: *seed_text,
            account,
            handle,
            device_key,
            identity_doc: records.identity_doc,
            device_list: records.device_list,
            verified_doc,
            verified_list,
        }
    }

    fn own(&self) -> OwnDevice<'_> {
        OwnDevice {
            account: &self.handle,
            device_key: &self.device_key,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            verified_device_list: &self.verified_list,
        }
    }

    fn public_key(&self) -> DeviceAuthPublicKey {
        self.device_key.public_key().unwrap()
    }

    /// The bytes of the account's `DeviceList` that `served` carries, read as
    /// a holder of the seed with no profile reads them (the exit of a
    /// recovery): this party has no observed set.
    fn list_bytes(&self, served: ServedDeviceList) -> Vec<u8> {
        served
            .for_recovery(&Seed::from_provisioning(&self.seed_text).unwrap())
            .unwrap()
    }

    /// The `DeviceList` the node at `address` serves for the account, as bytes.
    async fn served_list_at(&self, address: &str) -> Vec<u8> {
        let served =
            DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
                .fetch_device_list(*self.account.account_id().unwrap().as_bytes())
                .await
                .unwrap();
        self.list_bytes(served)
    }

    /// A `DeviceList` at `version`, signed with the account's keys, which any
    /// device that holds the seed can do.
    fn signed_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        support::signed_device_list(&self.account, version, devices)
    }

    /// The list of device 1 (this device) and, when given, the new key at id 2:
    /// active, or revoked.
    fn list_with(&self, new_key: Option<(DeviceAuthPublicKey, bool)>) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices.add(id(1), self.public_key()).unwrap();
        if let Some((key, revoked)) = new_key {
            devices.add(id(2), key).unwrap();
            if revoked {
                devices.revoke(&key).unwrap();
            }
        }
        devices
    }
}

/// Three real nodes: the first holds the invitation and the new device's own
/// mailboxes, the second holds the existing device's mailbox, and all three
/// serve the account's records.
struct World {
    _nodes: Vec<NodeProcess>,
    addresses: Vec<String>,
    existing: Arc<Existing>,
    mailbox: OwnMailbox,
    _mailbox_profile: TestProfile,
}

impl World {
    async fn new() -> Self {
        Self::with_node_flags(&[]).await
    }

    /// A world whose three nodes take the extra flags `extra`.
    async fn with_node_flags(extra: &[&str]) -> Self {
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

    fn nodes(&self) -> NodeAddresses {
        NodeAddresses {
            own_node: self.addresses[0].clone(),
            reply_node: self.addresses[1].clone(),
            directory_nodes: self.addresses.clone(),
        }
    }

    /// Publishes `bytes` as the `DeviceList` on every node.
    async fn publish_list(&self, bytes: Vec<u8>) {
        for address in &self.addresses {
            publish(address, RecordKind::DeviceList, bytes.clone()).await;
        }
    }

    /// What the existing device's mailbox holds on the reply node.
    async fn reply_mailbox(&self) -> Vec<Vec<u8>> {
        Libp2pNode::<ClassU>::connect(&self.addresses[1])
            .await
            .unwrap()
            .fetch(self.mailbox.mailbox_key())
            .await
            .unwrap()
    }
}

/// A new mailbox in `profile`, registered on the node at `address`.
async fn registered_mailbox(profile: &TestProfile, address: &str) -> OwnMailbox {
    let mailbox = profile.vault().create(&network(), &SystemClock).unwrap();
    let record = MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap();
    let vault = profile.vault();
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .register(&record, vault.refuse_when_removed().unwrap())
        .await
        .unwrap();
    mailbox
}

/// Publishes `bytes` as the record of `kind` at the node at `address`, as a
/// device of the account with no profile under test does.
async fn publish(address: &str, kind: RecordKind, bytes: Vec<u8>) {
    let sender = support::TestSender::new();
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
        .publish_record(kind, bytes, sender.permit())
        .await
        .unwrap();
}

/// A connector that records the directory nodes it was asked to reach and
/// runs a hook at each of those connections (a test moves a clock there, to
/// play a fetch that takes time).
struct Recording {
    inner: Libp2pConnector,
    directory: Arc<Mutex<Vec<String>>>,
    on_directory: Box<dyn Fn() + Send + Sync>,
    on_own: Box<dyn Fn() + Send + Sync>,
    on_outbound: Box<dyn Fn() + Send + Sync>,
    own_connections: Arc<AtomicUsize>,
    /// The addresses the device dialled for an outbound `Put`, in order.
    outbound: Arc<Mutex<Vec<String>>>,
}

impl Recording {
    fn new() -> (Self, Arc<Mutex<Vec<String>>>) {
        Self::with_hook(|| {})
    }

    fn with_hook(
        on_directory: impl Fn() + Send + Sync + 'static,
    ) -> (Self, Arc<Mutex<Vec<String>>>) {
        let directory = Arc::new(Mutex::new(Vec::new()));
        let recording = Self {
            inner: Libp2pConnector,
            directory: Arc::clone(&directory),
            on_directory: Box::new(on_directory),
            on_own: Box::new(|| {}),
            on_outbound: Box::new(|| {}),
            own_connections: Arc::new(AtomicUsize::new(0)),
            outbound: Arc::new(Mutex::new(Vec::new())),
        };
        (recording, directory)
    }

    /// Runs `hook` at each connection to the device's own node.
    fn on_own(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_own = Box::new(hook);
        self
    }

    /// Runs `hook` when a dial to the reply node has succeeded, before the
    /// connection is handed back: plays a dial that took long.
    fn on_outbound(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_outbound = Box::new(hook);
        self
    }

    /// Every address the device dialled for an outbound `Put`, in order.
    fn outbound_dials(&self) -> Vec<String> {
        self.outbound.lock().unwrap().clone()
    }

    /// How many connections to the device's own node were opened.
    fn own_connections(&self) -> usize {
        self.own_connections.load(Ordering::SeqCst)
    }
}

impl NodeConnector for Recording {
    type Own = <Libp2pConnector as NodeConnector>::Own;
    type Outbound = <Libp2pConnector as NodeConnector>::Outbound;

    async fn connect_own(&self, address: &str) -> Result<Self::Own, TransportError> {
        self.own_connections.fetch_add(1, Ordering::SeqCst);
        (self.on_own)();
        self.inner.connect_own(address).await
    }

    async fn connect_outbound(&self, address: &str) -> Result<Self::Outbound, TransportError> {
        self.outbound.lock().unwrap().push(address.to_owned());
        let node = self.inner.connect_outbound(address).await;
        (self.on_outbound)();
        node
    }
}

impl DirectoryConnector for Recording {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    async fn connect_directory(&self, address: &str) -> Result<Self::Node, TransportError> {
        self.directory.lock().unwrap().push(address.to_owned());
        (self.on_directory)();
        self.inner.connect_directory(address).await
    }
}

/// One linking in progress: both devices, both clocks, and the probes.
struct Scene {
    world: World,
    clock: Arc<dyn Clock>,
    /// The new device's monotonic clock, moved by hand.
    monotonic: Arc<ManualMonotonic>,
    existing_monotonic: Arc<ManualMonotonic>,
    existing_device: LinkingHolder,
    linking: NewDeviceLinking<Libp2pConnector>,
    code: zeroize::Zeroizing<String>,
    wiped: Arc<Wiped>,
    drafter: TestDrafter,
}

impl Scene {
    /// The invitation published, offered to and provisioned by the existing
    /// device (one grant for its own mailbox), and accepted by the new device.
    async fn accepted() -> Self {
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

    async fn confirmed() -> Self {
        let mut scene = Self::accepted().await;
        scene.linking.confirm_safety_number().unwrap();
        scene
    }

    async fn reply(&mut self) -> Result<ReplyOutcome, LinkingError> {
        self.linking
            .send_reply(&Libp2pConnector, &self.drafter, &self.world.nodes())
            .await
    }

    /// The reply sent: the new device waits for its listing.
    async fn replied() -> Self {
        let mut scene = Self::confirmed().await;
        assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
        assert_eq!(scene.linking.state(), LinkingState::Waiting);
        scene
    }

    /// The key the new device made.
    fn new_key(&self) -> DeviceAuthPublicKey {
        self.wiped.device_key.lock().unwrap().expect("a draft")
    }

    /// Whether the invitation is closed at the node: the same code is refused.
    async fn invitation_is_closed(&self) -> bool {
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
    fn assert_wiped(&self) {
        assert_eq!(self.linking.state(), LinkingState::Over);
        assert!(!self.linking.holds_secrets());
        assert_eq!(self.linking.carried_grant_count(), 0);
        assert!(self.linking.accepted().is_none());
        self.wiped.assert_everything_made_is_gone();
    }
}

fn ended(step: WaitStep) -> WaitEnd {
    match step {
        WaitStep::Ended(end) => end,
        WaitStep::Waiting => panic!("the wait was expected to end"),
    }
}

fn is_waiting(step: &WaitStep) -> bool {
    matches!(step, WaitStep::Waiting)
}

fn wiped_for(end: &WaitEnd) -> WipeReason {
    match end {
        WaitEnd::Wiped(reason) => *reason,
        WaitEnd::Linked(_) => panic!("the device was linked, a wipe was expected"),
    }
}

/// The existing device reads its mailbox, holds the reply and confirms the
/// safety number: the point where it would publish the new list (A9).
async fn existing_holds_the_reply(scene: &mut Scene) {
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

#[tokio::test(flavor = "multi_thread")]
async fn the_reply_reaches_the_existing_device_and_the_listing_links_the_new_one() {
    let mut scene = Scene::replied().await;
    assert!(
        scene.invitation_is_closed().await,
        "N7: the invitation is closed"
    );
    existing_holds_the_reply(&mut scene).await;
    scene
        .existing_device
        .lock()
        .await
        .pending()
        .expect("pending")
        .confirm_safety_number();
    // Before the listing there is nothing to link.
    let step = scene.linking.wait_step(&Libp2pConnector).await.unwrap();
    assert!(is_waiting(&step));

    // A6 to A9 through the one public entry: the reply is checked against the
    // list fetched now, `DeviceList` v2 is signed and published, and the grants
    // are stored after it (the cached list of `Scene` is not given to it).
    let profile_directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &profile_directory.path().join("existing.db"),
        b"linking new device test password",
        SEED_TEXT,
        &support::test_cost_environment(),
    )
    .unwrap();
    let mut directory = DirectoryClient::new(
        Libp2pConnector
            .connect_directory(&scene.world.addresses[0])
            .await
            .unwrap(),
    );
    let listed = scene
        .existing_device
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &profile,
            account: &scene.world.existing.handle,
            identity_doc: &scene.world.existing.verified_doc,
            identity_doc_bytes: &scene.world.existing.identity_doc,
            held_device_list: &pigeon_sdk::VerifiedOwnList::verify(
                scene.world.existing.device_list.clone(),
                scene.world.existing.verified_doc.keys(),
            )
            .unwrap(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
    assert_eq!(listed.device_key(), &scene.new_key());
    assert_eq!(listed.device_id(), id(2));
    assert_eq!(listed.list_version(), 2);
    let stored = profile.received_grants().unwrap();
    assert_eq!(stored.len(), 1, "one mailbox grant per network");
    assert!(scene.existing_device.lock().await.pending().is_none());

    let served = scene.world.existing.list_bytes(
        directory
            .fetch_device_list(
                *scene
                    .world
                    .existing
                    .account
                    .account_id()
                    .unwrap()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    );
    for address in &scene.world.addresses[1..] {
        publish(address, RecordKind::DeviceList, served.clone()).await;
    }
    let WaitEnd::Linked(linked) = ended(scene.linking.wait_step(&Libp2pConnector).await.unwrap())
    else {
        panic!("the verified listing lists the device");
    };
    assert_eq!(linked.device_id(), id(2));
    assert_eq!(linked.draft().device_key(), &scene.new_key());
    assert_eq!(
        scene.wiped.erase_calls.load(Ordering::SeqCst),
        0,
        "nothing is wiped"
    );
    // The new device's mailbox is registered at its own node.
    let mailbox = linked
        .draft()
        .mailboxes()
        .load(&network())
        .unwrap()
        .unwrap();
    let blobs = Libp2pNode::<ClassU>::connect(&scene.world.addresses[0])
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .expect("registered at the own node");
    assert_eq!(blobs.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reply_of_a_temporary_identity_carries_the_zero_claim() {
    let scene = Scene::replied().await;
    let blobs = scene.world.reply_mailbox().await;
    let [blob] = blobs.as_slice() else {
        panic!("one reply expected, got {}", blobs.len());
    };
    // The temporary identity has no PQ key: its one reply claims the fixed
    // all-zero value, so one reply has one header (ADR 0025 section 2.8.4).
    let envelope = Envelope::decode(blob).unwrap();
    assert_eq!(envelope.sender_claim, TEMPORARY_SENDER_CLAIM);
    assert_eq!(envelope.sender_claim.as_bytes(), &[0; 32]);
    let mut device = scene.existing_device.lock().await;
    let pending = device.pending().expect("pending");
    assert_eq!(&envelope.sender_identity, pending.temporary_identity_key());
    assert_eq!(envelope.sender_device, DeviceId::new(1).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_made_or_sent_before_the_safety_number_is_confirmed() {
    let mut scene = Scene::accepted().await;
    assert_eq!(scene.reply().await, Err(LinkingError::NotConfirmed));
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    assert!(
        scene.invitation_is_closed().await,
        "N7: closed at the acceptance, not at the reply"
    );
    scene.linking.confirm_safety_number().unwrap();
    assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
    assert_eq!(scene.world.reply_mailbox().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_existing_device_timing_out_after_the_reply_ends_in_the_deadline_wipe() {
    let mut scene = Scene::replied().await;
    existing_holds_the_reply(&mut scene).await;
    // The existing device lets its pending state time out (LV10).
    scene.existing_monotonic.advance(REPLY_DEADLINE);
    assert!(scene.existing_device.lock().await.pending().is_none());
    // No pending linking, so no confirmed reply and no new list.

    // The new device sees only the old list for the whole wait.
    scene.monotonic.advance(Duration::from_secs(60));
    assert!(is_waiting(
        &scene.linking.wait_step(&Libp2pConnector).await.unwrap()
    ));
    scene.monotonic.advance(
        NEW_DEVICE_WAIT
            .saturating_sub(Duration::from_secs(60))
            .saturating_sub(Duration::from_nanos(1)),
    );
    assert!(is_waiting(
        &scene.linking.wait_step(&Libp2pConnector).await.unwrap()
    ));
    scene.monotonic.advance(Duration::from_nanos(1));
    let end = ended(scene.linking.wait_step(&Libp2pConnector).await.unwrap());
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_existing_device_cancelling_after_the_reply_ends_in_the_deadline_wipe() {
    let mut scene = Scene::replied().await;
    existing_holds_the_reply(&mut scene).await;
    scene.existing_device.lock().await.cancel_pending();
    assert!(scene.existing_device.lock().await.pending().is_none());

    // Nothing tells the new device: it waits, then the cap wipes it.
    scene.monotonic.advance(Duration::from_mins(5));
    assert!(is_waiting(
        &scene.linking.wait_step(&Libp2pConnector).await.unwrap()
    ));
    scene.monotonic.advance(Duration::from_mins(7));
    let end = scene.linking.wait(&Libp2pConnector).await.unwrap();
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_newer_list_that_revokes_the_key_wipes_before_the_deadline() {
    let mut scene = Scene::replied().await;
    let list = scene.world.existing.signed_list(
        2,
        &scene
            .world
            .existing
            .list_with(Some((scene.new_key(), true))),
    );
    scene.world.publish_list(list).await;
    let end = ended(scene.linking.wait_step(&Libp2pConnector).await.unwrap());
    assert_eq!(wiped_for(&end), WipeReason::Revoked);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_list_that_does_not_name_the_key_does_not_end_the_wait() {
    let mut scene = Scene::replied().await;
    let list = scene
        .world
        .existing
        .signed_list(2, &scene.world.existing.list_with(None));
    scene.world.publish_list(list).await;
    assert!(is_waiting(
        &scene.linking.wait_step(&Libp2pConnector).await.unwrap()
    ));
    assert_eq!(scene.linking.state(), LinkingState::Waiting);
    assert!(scene.linking.holds_secrets());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_cancelling_during_the_wait_wipes_everything() {
    let mut scene = Scene::replied().await;
    let handle = scene.linking.cancel_handle();
    let canceller = async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        handle.cancel();
    };
    // Bounded, so a cancel that is ignored fails the test instead of waiting
    // out the 12 minutes of the wait.
    let waiting = tokio::time::timeout(
        Duration::from_secs(30),
        scene.linking.wait(&Libp2pConnector),
    );
    let (end, ()) = tokio::join!(waiting, canceller);
    let end = end.expect("the cancel ended the wait").unwrap();
    assert_eq!(wiped_for(&end), WipeReason::Cancelled);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspend_jump_ends_the_wait_even_when_the_listing_is_there() {
    let mut scene = Scene::replied().await;
    let list = scene.world.existing.signed_list(
        2,
        &scene
            .world
            .existing
            .list_with(Some((scene.new_key(), false))),
    );
    scene.world.publish_list(list).await;
    // The machine slept: the suspend-counting clock counts it.
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    let end = ended(scene.linking.wait_step(&Libp2pConnector).await.unwrap());
    assert_eq!(
        wiped_for(&end),
        WipeReason::Deadline,
        "a hard cap: no list moves it"
    );
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_would_go_later_than_ten_minutes_after_the_acceptance_is_not_sent() {
    let mut scene = Scene::confirmed().await;
    scene
        .monotonic
        .advance(REPLY_DEADLINE + Duration::from_secs(1));
    assert_eq!(
        scene.reply().await,
        Ok(ReplyOutcome::Wiped(WipeReason::ReplyTooLate))
    );
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(scene.invitation_is_closed().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_exactly_ten_minutes_after_the_acceptance_is_still_sent() {
    let mut scene = Scene::confirmed().await;
    scene.monotonic.advance(REPLY_DEADLINE);
    assert_eq!(scene.reply().await, Ok(ReplyOutcome::Sent));
    assert_eq!(scene.world.reply_mailbox().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn r3_no_reply_is_sent_when_the_initiator_is_no_longer_active() {
    let mut scene = Scene::confirmed().await;
    // A sibling revoked the existing device after it provisioned.
    let mut devices = DeviceSet::new();
    devices
        .add(id(1), scene.world.existing.public_key())
        .unwrap();
    devices.revoke(&scene.world.existing.public_key()).unwrap();
    devices
        .add(
            id(3),
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap();
    let list = scene.world.existing.signed_list(2, &devices);
    scene.world.publish_list(list).await;
    let (recording, _log) = Recording::new();
    let nodes = scene.world.nodes();
    assert_eq!(
        scene
            .linking
            .send_reply(&recording, &scene.drafter, &nodes)
            .await,
        Ok(ReplyOutcome::Wiped(WipeReason::InitiatorNotActive))
    );
    // R3 comes before anything is made or registered (R10).
    scene.wiped.assert_nothing_was_made();
    assert_eq!(recording.own_connections(), 0, "no mailbox was registered");
    assert!(
        scene.world.reply_mailbox().await.is_empty(),
        "no reply was put"
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(scene.invitation_is_closed().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_fetch_of_the_listing_uses_a_different_node_than_the_one_before() {
    let mut scene = Scene::confirmed().await;
    let (recording, log) = Recording::new();
    let nodes = scene.world.nodes();
    assert_eq!(
        scene
            .linking
            .send_reply(&recording, &scene.drafter, &nodes)
            .await,
        Ok(ReplyOutcome::Sent)
    );
    for _ in 0..6 {
        assert!(is_waiting(
            &scene.linking.wait_step(&recording).await.unwrap()
        ));
    }
    let fetched = log.lock().unwrap().clone();
    assert_eq!(fetched.len(), 7, "R3 and six fetches of the wait");
    for pair in fetched.windows(2) {
        assert_ne!(pair[0], pair[1], "never the same node twice in a row");
    }
    for address in &nodes.directory_nodes {
        assert!(fetched.contains(address), "every node is used: {address}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_that_runs_past_the_cap_does_not_link_even_with_the_listing_there() {
    let mut scene = Scene::replied().await;
    let list = scene.world.existing.signed_list(
        2,
        &scene
            .world
            .existing
            .list_with(Some((scene.new_key(), false))),
    );
    scene.world.publish_list(list).await;
    scene
        .monotonic
        .advance(NEW_DEVICE_WAIT.saturating_sub(Duration::from_secs(1)));
    // The node answers, but only after the cap passed (a long suspend inside
    // the fetch): the answer is not used.
    let monotonic = Arc::clone(&scene.monotonic);
    let (slow, _log) = Recording::with_hook(move || monotonic.advance(Duration::from_secs(2)));
    let end = ended(scene.linking.wait_step(&slow).await.unwrap());
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn at_the_cap_no_directory_node_is_asked() {
    let mut scene = Scene::replied().await;
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    let (recording, log) = Recording::new();
    let end = ended(scene.linking.wait_step(&recording).await.unwrap());
    assert_eq!(wiped_for(&end), WipeReason::Deadline);
    assert_eq!(log.lock().unwrap().len(), 0, "no fetch past the cap");
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_becomes_late_while_it_is_prepared_is_not_sent() {
    let mut scene = Scene::confirmed().await;
    // The check just before the put is the last one: the directory fetch of R3
    // takes the time (the machine suspended in it) and the reply would be late.
    let monotonic = Arc::clone(&scene.monotonic);
    let (slow, _log) =
        Recording::with_hook(move || monotonic.advance(REPLY_DEADLINE + Duration::from_secs(1)));
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&slow, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::ReplyTooLate)));
    assert_eq!(
        scene.world.reply_mailbox().await.len(),
        0,
        "nothing was put"
    );
    scene.assert_wiped();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_offer_after_the_acceptance_is_refused_at_the_node() {
    let scene = Scene::accepted().await;
    let other = LinkingHolder::new(
        Arc::clone(&scene.clock),
        Arc::clone(&scene.existing_monotonic) as Arc<dyn MonotonicClock>,
    );
    let refused = other
        .lock()
        .await
        .offer(&Libp2pConnector, &scene.code, CodeOrigin::Scanned)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_before_the_reply_makes_no_key_and_puts_nothing() {
    let mut scene = Scene::confirmed().await;
    scene.linking.cancel_handle().cancel();
    assert_eq!(
        scene.reply().await,
        Ok(ReplyOutcome::Wiped(WipeReason::Cancelled))
    );
    scene.wiped.assert_nothing_was_made();
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_during_r3_makes_no_key_and_puts_nothing() {
    let mut scene = Scene::confirmed().await;
    let handle = scene.linking.cancel_handle();
    let (recording, _log) = Recording::with_hook(move || handle.cancel());
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&recording, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Cancelled)));
    scene.wiped.assert_nothing_was_made();
    assert_eq!(recording.own_connections(), 0);
    assert_eq!(scene.world.reply_mailbox().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_while_the_keys_are_registered_wipes_them_and_puts_nothing() {
    let mut scene = Scene::confirmed().await;
    let handle = scene.linking.cancel_handle();
    let (recording, _log) = Recording::new();
    let recording = recording.on_own(move || handle.cancel());
    let nodes = scene.world.nodes();
    let outcome = scene
        .linking
        .send_reply(&recording, &scene.drafter, &nodes)
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Cancelled)));
    assert_eq!(
        scene.world.reply_mailbox().await.len(),
        0,
        "the check right before the put"
    );
    scene.assert_wiped();
}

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
    assert_eq!(linking.poll().await, Ok(Watch::Cancelled));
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
    assert_eq!(linking.poll().await, Ok(Watch::Cancelled));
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
    assert_eq!(linking.poll().await, Ok(Watch::Cancelled));
    assert_eq!(linking.state(), LinkingState::Over);
    let existing = LinkingHolder::new(
        clock,
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    );
    let refused = existing
        .lock()
        .await
        .offer(&Libp2pConnector, &code, CodeOrigin::Scanned)
        .await;
    assert_eq!(refused.err(), Some(LinkingError::CodeUnknownOrExpired));
}

/// A `Register` that the node drops unanswered (the source prefix is over its
/// rate; ADR 0021 section 2.3, "A `Register` that gets no answer") ends on the
/// client as a failed request or a time-out, which is exactly what the resend
/// of the reply retries. The same record sent again on a new connection once
/// the bucket refilled is accepted, with no second signature.
#[tokio::test(flavor = "multi_thread")]
async fn a_register_the_node_drops_ends_as_no_answer_and_the_same_record_is_accepted_later() {
    let (_node, address) = spawn_node(&[
        "--register-burst-per-prefix",
        "1",
        "--registers-per-hour-per-prefix",
        "3600",
    ]);
    let sender = support::TestSender::new();
    let signed_record = || {
        MailboxRegistration::sign(
            &pigeon_crypto::mailbox_key::MailboxKey::generate_for_tests().unwrap(),
            1,
            &MailboxWriteKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap()
    };
    let first = signed_record();
    let held_back = signed_record();
    let mut node = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    node.register(&first, sender.permit()).await.unwrap();

    let dropped = node.register(&held_back, sender.permit()).await;

    assert!(
        matches!(
            dropped,
            Err(TransportError::Request(_) | TransportError::TimedOut)
        ),
        "the dropped Register ends with no answer, got {dropped:?}"
    );
    // The bucket refills one token a second.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut again = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    again
        .register(&held_back, sender.permit())
        .await
        .expect("the same record is accepted once the prefix has a token");
}
