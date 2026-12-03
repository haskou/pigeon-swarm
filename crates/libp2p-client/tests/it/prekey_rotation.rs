// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the own static prekey pair at app open, against the real
//! `pigeon-node` binary over TCP on the loopback address (spec 3.2.1 rows P1 to
//! P5; ADR 0014 section 2.6.1). Accounts made the way F01 makes them (a seed
//! shown and confirmed, a profile with Argon2id at the test cost of ADR 0002
//! section 2.3), a messenger over each profile, the real directory and intro
//! queue, real libsignal sessions: no fake cryptography.
//!
//! Bob's profile reads a wall clock the test moves; every open of Bob is a new
//! receiver, whose first round runs the static step. A sender's connector can
//! hold its intro blobs back, the way a message is late on the way: the blob
//! was sealed from the bundle the sender fetched then, and the test hands it to
//! the node later. Three first messages: one from the bundle served before the
//! rotation, read during the grace; one from the same bundle, read after the
//! retired pair was wiped; one from the bundle of version 2, read after that.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{path::Path, sync::Arc, time::Duration};

use pigeon_crypto::account::AccountId;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{Clock, ManualClock, SystemClock};
use pigeon_sdk::{
    ContactCard, InboxOutcome, Messenger, NodeRoles, Profile, PublishRequest, Receiver,
    directory::DirectoryClient,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    port::{DirectoryConnector, IntroNode, NodeConnector},
};

use crate::support::networks::network;
use crate::support::{
    self,
    displayed_seed::confirm_new_identity,
    node_process::NodeProcess,
    recording_connector::{Recording, RecordingOutbound, RecordingOwn},
};

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "static prekey rotation test password";
/// How long Bob waits for a message in his intro queue.
const WAIT: Duration = Duration::from_secs(30);
/// The rotation period and the grace (spec 3.2 "Prekey refresh"; ADR 0014
/// section 2.6.1), as literals: 30 days.
const PERIOD: Duration = Duration::from_hours(30 * 24);
const GRACE: Duration = Duration::from_hours(30 * 24);
const DAY: Duration = Duration::from_hours(24);

fn roles_of(address: &str) -> NodeRoles {
    NodeRoles::choose(&[address.to_owned()]).unwrap()
}

// ---- the connector of a sender ------------------------------------------------

/// A recording connector that holds back every intro blob from now on, the way
/// a message is late on the way.
fn holding() -> Recording {
    let net = Recording::new();
    net.hold_intros();
    net
}

/// Hands every blob `net` held back to the intro queue of its device at
/// `address`, as a message that was late on the way.
async fn deliver_held(net: &Recording, address: &str) {
    let blobs = net.take_held_intros();
    assert!(!blobs.is_empty(), "a blob was held");
    let sender = support::TestSender::new();
    let mut outbound = Libp2pConnector.connect_outbound(address).await.unwrap();
    for (device, blob) in blobs {
        outbound
            .send_intro(&device, blob, sender.permit())
            .await
            .unwrap();
    }
}

// ---- the people ----------------------------------------------------------------

/// One account's first device: its profile on disk, with a mailbox in `public`.
struct Party {
    profile: Profile,
    account_id: AccountId,
    device: pigeon_sdk::DeviceId,
    _directory: tempfile::TempDir,
}

impl Party {
    /// A new account created and published at `address` the way F01 does, its
    /// pair created on `clock`, then reopened with its password alone on the
    /// wall clock `wall_clock` (the real one when `None`).
    async fn published_at(
        address: &str,
        clock: &dyn Clock,
        wall_clock: Option<&ManualClock>,
    ) -> Self {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                clock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = open(&path, wall_clock);
        let account_id = profile.device_account().unwrap().account_id().unwrap();
        let device = profile.device_id();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        Self {
            profile,
            account_id,
            device,
            _directory: directory,
        }
    }
}

fn open(path: &Path, wall_clock: Option<&ManualClock>) -> Profile {
    let environment = match wall_clock {
        Some(clock) => support::test_cost_environment().with_wall_clock(clock.wall_clock()),
        None => support::test_cost_environment(),
    };
    Profile::open_existing_in(path, PASSWORD.as_bytes(), &environment).unwrap()
}

/// A device in a test: its messenger and the card that reaches it.
struct Device<'profile> {
    net: Recording,
    roles: NodeRoles,
    messenger: Messenger<'profile, Recording>,
    card: ContactCard,
}

impl<'profile> Device<'profile> {
    async fn start(party: &'profile Party, net: Recording, address: &str) -> Self {
        let roles = roles_of(address);
        let messenger = Messenger::new(net.clone(), &party.profile, Arc::new(SystemClock)).unwrap();
        drop(messenger.publish_inbox(&network(), &roles).await.unwrap());
        let card = messenger.contact_card(&roles).await.unwrap();
        Self {
            net,
            roles,
            messenger,
            card,
        }
    }

    /// An open of this device: a new receiver, whose first round runs the
    /// static step.
    async fn open(&self) -> Receiver<'profile, RecordingOwn, RecordingOutbound> {
        self.messenger
            .publish_inbox(&network(), &self.roles)
            .await
            .unwrap()
    }

    /// Writes `text` to `to` as a first message (no grant: the intro queue).
    async fn send_first(&self, to: &ContactCard, text: &[u8]) {
        let mut inbox = self.open().await;
        let report = self
            .messenger
            .send(&mut inbox, to, &network(), text)
            .await
            .unwrap();
        assert!(report.delivered_to_all(), "the first message left");
    }
}

/// Bob's open on his wall clock: one round that reads and runs the static
/// step, and the texts of every message it read.
async fn bob_opens(bob: &Device<'_>) -> Vec<Vec<u8>> {
    let mut receiver = bob.open().await;
    let mut texts = Vec::new();
    loop {
        match receiver.poll().await {
            Ok(Some(InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text))) => {
                texts.push(text.to_vec());
                receiver.confirm_delivered().await.unwrap();
            }
            Ok(Some(InboxOutcome::Control | InboxOutcome::Linking(_))) => {
                receiver.confirm_delivered().await.unwrap();
            }
            Ok(None) | Err(_) => return texts,
        }
    }
}

/// Bob's open that waits up to [`WAIT`] for one message.
async fn bob_reads_one(bob: &Device<'_>) -> Vec<u8> {
    let mut receiver = bob.open().await;
    loop {
        match receiver
            .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text) => {
                return text.to_vec();
            }
            InboxOutcome::Control | InboxOutcome::Linking(_) => {}
        }
    }
}

/// The bundle version the node serves for Bob's device now.
async fn served_version(address: &str, bob: &Party) -> u64 {
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
    directory
        .fetch_bundle(*bob.account_id.as_bytes(), bob.device.get())
        .await
        .unwrap()
        .bundle
        .version
}

/// The scene: the node, Bob on a clock the test moves, and the two parties
/// whose first messages to Bob are held. Both sealed theirs from the bundle the
/// node served before the rotation; then Bob opens once at the period and
/// rotates.
struct Scene {
    _node: NodeProcess,
    address: String,
    bob_clock: ManualClock,
}

impl Scene {
    fn new() -> Self {
        let (node, address) = NodeProcess::busy_identities_and_mailboxes();
        Self {
            _node: node,
            address,
            bob_clock: ManualClock::at(SystemClock.now()),
        }
    }
}

// ---- the grace and the drop ---------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_from_the_bundle_fetched_before_the_rotation_opens_during_the_grace() {
    let scene = Scene::new();
    let bob_party =
        Party::published_at(&scene.address, &scene.bob_clock, Some(&scene.bob_clock)).await;
    let alice_party = Party::published_at(&scene.address, &SystemClock, None).await;
    let bob = Device::start(&bob_party, Recording::new(), &scene.address).await;
    let alice = Device::start(&alice_party, holding(), &scene.address).await;
    alice
        .send_first(&bob.card, b"sealed before the rotation")
        .await;
    assert_eq!(served_version(&scene.address, &bob_party).await, 1);

    scene.bob_clock.advance(PERIOD);
    assert_eq!(bob_opens(&bob).await, Vec::<Vec<u8>>::new());
    assert_eq!(
        served_version(&scene.address, &bob_party).await,
        2,
        "the open at the period published the rotated bundle"
    );

    deliver_held(&alice.net, &scene.address).await;
    scene.bob_clock.advance(DAY);

    assert_eq!(bob_reads_one(&bob).await, b"sealed before the rotation");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_from_the_bundle_fetched_before_the_rotation_is_not_opened_after_the_drop()
{
    let scene = Scene::new();
    let bob_party =
        Party::published_at(&scene.address, &scene.bob_clock, Some(&scene.bob_clock)).await;
    let carol_party = Party::published_at(&scene.address, &SystemClock, None).await;
    let bob = Device::start(&bob_party, Recording::new(), &scene.address).await;
    let carol = Device::start(&carol_party, holding(), &scene.address).await;
    carol.send_first(&bob.card, b"late past the grace").await;

    scene.bob_clock.advance(PERIOD);
    assert_eq!(bob_opens(&bob).await, Vec::<Vec<u8>>::new());
    assert_eq!(served_version(&scene.address, &bob_party).await, 2);
    scene.bob_clock.advance(GRACE);
    assert_eq!(
        bob_opens(&bob).await,
        Vec::<Vec<u8>>::new(),
        "the open at the stamp plus 30 days wipes the retired pair"
    );

    deliver_held(&carol.net, &scene.address).await;
    scene.bob_clock.advance(DAY);
    let mut read = Vec::new();
    for _ in 0..3 {
        read.extend(bob_opens(&bob).await);
    }

    assert!(
        !read.contains(&b"late past the grace".to_vec()),
        "a first message to the wiped pair does not open"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_from_the_version_two_bundle_the_node_serves_opens_after_the_drop() {
    let scene = Scene::new();
    let bob_party =
        Party::published_at(&scene.address, &scene.bob_clock, Some(&scene.bob_clock)).await;
    let dave_party = Party::published_at(&scene.address, &SystemClock, None).await;
    let bob = Device::start(&bob_party, Recording::new(), &scene.address).await;
    let dave = Device::start(&dave_party, holding(), &scene.address).await;

    scene.bob_clock.advance(PERIOD);
    assert_eq!(bob_opens(&bob).await, Vec::<Vec<u8>>::new());
    assert_eq!(served_version(&scene.address, &bob_party).await, 2);
    dave.send_first(&bob.card, b"sealed from version two").await;
    scene.bob_clock.advance(GRACE);
    assert_eq!(bob_opens(&bob).await, Vec::<Vec<u8>>::new(), "the drop");

    deliver_held(&dave.net, &scene.address).await;
    scene.bob_clock.advance(DAY);

    assert_eq!(bob_reads_one(&bob).await, b"sealed from version two");
}
