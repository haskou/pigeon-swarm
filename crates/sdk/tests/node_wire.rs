// SPDX-License-Identifier: AGPL-3.0-only
//! PS-501 on the real wire: the `sdk` against the real `pigeon-node` binary
//! over TCP on the loopback address. The cryptography is the real one on both
//! sides (the mailbox key, the write key and their proofs; a real sealed store);
//! nothing is a stand-in. The cases that need a node to misbehave are in
//! `tests/it/messenger.rs`, over an in-memory network.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::{clock::Clock, mailbox_registration::MailboxRegistration};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_sdk::{
    DeviceAccount, Libp2pConnector, MailboxVault, Messenger, NodeRoles, SharedVault,
    error::{SdkError, TransportError},
    libp2p_node::{ClassN, ClassU, Libp2pNode},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    port::{OutboundNode as _, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;

mod support;
use support::{TestProfile, message, node_process::NodeProcess};

// The intro queue of a device (PS-996). Separate files in this binary, so the
// node and the helpers above are shared and no new test binary is made.
#[path = "node_wire/intro.rs"]
mod intro;
#[path = "node_wire/intro_misbehaving_peer.rs"]
mod intro_misbehaving_peer;

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";
const MARKER: &[u8] = b"PS501-WIRE-MARKER-3b7e90a2";

fn public() -> NetworkId {
    NetworkId::new(b"public".to_vec()).unwrap()
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemClock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn roles(addresses: &[&str]) -> NodeRoles {
    let addresses: Vec<String> = addresses.iter().map(|a| (*a).to_owned()).collect();
    NodeRoles::choose(&addresses).unwrap()
}

/// The registration record of `mailbox` at its stored version.
fn record_of(mailbox: &OwnMailbox) -> MailboxRegistration {
    MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap()
}

/// A device on the real connector: its messenger and the vault of its keys.
struct Device {
    messenger: Messenger<Libp2pConnector>,
    vault: SharedVault,
    /// Whether the vault records the registrations a node accepted.
    record_registrations: Arc<AtomicBool>,
    profile: TestProfile,
}

impl Device {
    fn new(seed: &[u8; 64]) -> Self {
        Self::on(seed, TestProfile::new())
    }

    fn on(seed: &[u8; 64], profile: TestProfile) -> Self {
        let device = profile.device_state();
        let test_vault = profile.vault();
        let record_registrations = test_vault.registration_record_switch();
        let vault = SharedVault::new(test_vault);
        let messenger = Messenger::new(
            Libp2pConnector,
            DeviceAccount::from_seed_bytes(seed, device.registration_id()).unwrap(),
            vault.clone(),
            Arc::new(SystemClock),
        );
        Self {
            messenger,
            vault,
            record_registrations,
            profile,
        }
    }

    fn restarted(self, seed: &[u8; 64]) -> Self {
        Self::on(seed, self.profile)
    }

    fn mailbox(&self) -> OwnMailbox {
        self.vault.load(&public()).unwrap().expect("a mailbox")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_is_registered_written_and_read_with_its_own_keys_on_a_real_node() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile.vault().create(&public(), &SystemClock).unwrap();
    let mut own = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    let mut outbound = Libp2pNode::<ClassN>::connect(&address).await.unwrap();

    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    outbound
        .put(
            &mailbox.mailbox_id(),
            MARKER.to_vec(),
            mailbox.write_key(),
            now_ms(),
            support::TestSender::new().permit().into(),
        )
        .await
        .unwrap();
    let blobs = own.fetch(mailbox.mailbox_key()).await.unwrap();

    assert_eq!(blobs, vec![MARKER.to_vec()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_crosses_two_real_nodes_and_the_second_never_holds_the_mailbox() {
    let (first, second) = (NodeProcess::spawn(), NodeProcess::spawn());
    let (first_address, second_address) = (first.address(), second.address());
    let alice = Device::new(ALICE_SEED);
    let bob = Device::new(BOB_SEED);
    let bob_roles = roles(&[&first_address, &second_address]);
    let (mut bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public(), &bob_roles)
        .await
        .unwrap();

    alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox().write_key())
        .await
        .unwrap();
    let received = bob_inbox
        .receive(Duration::from_secs(20), MIN_RECEIVE_POLL_INTERVAL)
        .await
        .map(message)
        .unwrap();

    assert!(bob_roles.is_split());
    assert_eq!(bob_card.node_address(), first_address);
    assert_eq!(received.as_slice(), MARKER);
    // The class N node never saw the mailbox.
    let mut other = Libp2pNode::<ClassU>::connect(&second_address)
        .await
        .unwrap();
    let on_other = other.fetch(bob.mailbox().mailbox_key()).await;
    assert_eq!(
        on_other.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_connections_to_one_node_have_two_client_peer_ids_and_the_same_node_peer_id() {
    let node = NodeProcess::spawn();
    let address = node.address();

    let own = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    let outbound = Libp2pNode::<ClassN>::connect(&address).await.unwrap();

    assert_ne!(own.client_peer_id(), outbound.client_peer_id());
    assert_eq!(own.node_peer_id(), outbound.node_peer_id());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_roles_of_two_real_nodes_put_the_two_classes_on_two_different_nodes() {
    let (first, second) = (NodeProcess::spawn(), NodeProcess::spawn());
    let (first_address, second_address) = (first.address(), second.address());
    let split = roles(&[&first_address, &second_address]);

    let own = Libp2pNode::<ClassU>::connect(split.own()).await.unwrap();
    let outbound = Libp2pNode::<ClassN>::connect(split.named()).await.unwrap();

    assert_ne!(own.node_peer_id(), outbound.node_peer_id());
    assert_ne!(own.client_peer_id(), outbound.client_peer_id());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_with_the_key_of_another_mailbox_is_denied() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let (profile, other_profile) = (TestProfile::new(), TestProfile::new());
    let registered = profile.vault().create(&public(), &SystemClock).unwrap();
    let other = other_profile
        .vault()
        .create(&public(), &SystemClock)
        .unwrap();
    let mut own = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    own.register(&record_of(&registered), support::TestSender::new().permit())
        .await
        .unwrap();

    let result = own.fetch(other.mailbox_key()).await;

    assert_eq!(
        result.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_with_a_write_key_the_mailbox_does_not_have_is_denied_and_stores_nothing() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let (profile, stranger_profile) = (TestProfile::new(), TestProfile::new());
    let mailbox = profile.vault().create(&public(), &SystemClock).unwrap();
    let stranger = stranger_profile
        .vault()
        .create(&public(), &SystemClock)
        .unwrap();
    let mut own = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    let mut outbound = Libp2pNode::<ClassN>::connect(&address).await.unwrap();

    let result = outbound
        .put(
            &mailbox.mailbox_id(),
            MARKER.to_vec(),
            stranger.write_key(),
            now_ms(),
            support::TestSender::new().permit().into(),
        )
        .await;

    assert_eq!(
        result.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
    assert_eq!(
        own.fetch(mailbox.mailbox_key()).await.unwrap(),
        Vec::<Vec<u8>>::new()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_with_a_timestamp_outside_the_replay_window_reports_the_node_time() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile.vault().create(&public(), &SystemClock).unwrap();
    let mut own = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    let mut outbound = Libp2pNode::<ClassN>::connect(&address).await.unwrap();
    let an_hour_ago = now_ms() - 3_600_000;

    let result = outbound
        .put(
            &mailbox.mailbox_id(),
            MARKER.to_vec(),
            mailbox.write_key(),
            an_hour_ago,
            support::TestSender::new().permit().into(),
        )
        .await;

    let Some(TransportError::TimestampRefused { node_time_ms }) = result.err() else {
        panic!("expected a timestamp refusal");
    };
    assert!(node_time_ms.abs_diff(now_ms()) < 60_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_closed_to_new_mailboxes_is_reported_as_closed_and_the_owner_does_not_rotate() {
    let node = NodeProcess::spawn_with(&[]);
    let address = node.address();
    let bob = Device::new(BOB_SEED);

    let result = bob
        .messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await;

    assert_eq!(
        result.err(),
        Some(SdkError::Transport(TransportError::Rejected(
            ErrorCode::RegistrationClosed
        )))
    );
    assert_eq!(bob.mailbox().registration_version(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_finds_the_mailbox_registered_and_the_node_still_serves_it_with_the_same_keys() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let bob = Device::new(BOB_SEED);
    let (_inbox, first_card) = bob
        .messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await
        .unwrap();

    let bob = bob.restarted(BOB_SEED);
    let (mut inbox, second_card) = bob
        .messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await
        .unwrap();

    assert_eq!(first_card.mailbox_id(), second_card.mailbox_id());
    assert_eq!(bob.mailbox().registration_version(), 1);
    assert!(inbox.poll().await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_the_node_holds_with_other_bytes_makes_the_owner_rotate_and_the_old_write_key_stops_working()
 {
    let node = NodeProcess::spawn();
    let address = node.address();
    let alice = Device::new(ALICE_SEED);
    let bob = Device::new(BOB_SEED);
    // The crash between the node's answer and the device's record of it.
    bob.record_registrations.store(false, Ordering::SeqCst);
    let (_inbox, _card) = bob
        .messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await
        .unwrap();
    let first_version = bob.mailbox();
    let bob = bob.restarted(BOB_SEED);

    let (mut inbox, card) = bob
        .messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await
        .unwrap();

    let rotated = bob.mailbox();
    assert_eq!(rotated.registration_version(), 2);
    alice
        .messenger
        .send(&card, MARKER, rotated.write_key())
        .await
        .unwrap();
    let stale = alice
        .messenger
        .send(&card, MARKER, first_version.write_key())
        .await;
    assert_eq!(
        stale.err(),
        Some(SdkError::Transport(TransportError::Rejected(
            ErrorCode::Denied
        )))
    );
    let received = inbox
        .receive(Duration::from_secs(20), MIN_RECEIVE_POLL_INTERVAL)
        .await
        .map(message)
        .unwrap();
    assert_eq!(received.as_slice(), MARKER);
}
