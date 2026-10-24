// SPDX-License-Identifier: AGPL-3.0-only
//! PS-016: the messenger over an in-memory network. The cryptography is the
//! real one (libsignal sessions through `pigeon-core`); only the nodes are
//! stand-ins that keep blobs in a map. The real node is exercised by the
//! Docker e2e flow `skeleton_two_cli_roundtrip`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![expect(
    clippy::unused_async_trait_impl,
    reason = "the in-memory stand-ins implement async trait methods with nothing to await"
)]

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_crypto::{clock::Clock, device_auth::DeviceAuthKey};
use pigeon_proto::mailbox::{ErrorCode, MailboxId};
use pigeon_sdk::{
    ContactCard, DeviceState, Messenger,
    device::device_account,
    error::{SdkError, TransportError},
    port::{MailboxNode, NodeConnector},
};

mod support;
use support::TestProfile;

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";
const NODE_A: &str = "node-a";
const NODE_B: &str = "node-b";
const MARKER: &[u8] = b"PS016-SDK-MARKER-9f2c41d7";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

/// The blobs of every node, by node address and mailbox.
#[derive(Default)]
struct Network {
    blobs: HashMap<(String, MailboxId), Vec<Vec<u8>>>,
    registered: HashSet<(String, MailboxId)>,
    /// The public key each registration carried, in the order registered.
    registered_keys: Vec<Vec<u8>>,
    /// The public key of each read, in the order read.
    fetch_keys: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
struct FakeNetwork(Arc<Mutex<Network>>);

impl FakeNetwork {
    fn stored(&self, node: &str) -> Vec<Vec<u8>> {
        let network = self.0.lock().unwrap();
        network
            .blobs
            .iter()
            .filter(|((address, _), _)| address == node)
            .flat_map(|(_, blobs)| blobs.clone())
            .collect()
    }

    fn registered_keys(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().registered_keys.clone()
    }

    fn fetch_keys(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().fetch_keys.clone()
    }

    fn put_raw(&self, node: &str, mailbox: MailboxId, blob: Vec<u8>) {
        let mut network = self.0.lock().unwrap();
        network
            .blobs
            .entry((node.to_owned(), mailbox))
            .or_default()
            .push(blob);
    }
}

struct FakeNode {
    network: FakeNetwork,
    address: String,
}

impl NodeConnector for FakeNetwork {
    type Node = FakeNode;

    async fn connect(&self, address: &str) -> Result<FakeNode, TransportError> {
        Ok(FakeNode {
            network: self.clone(),
            address: address.to_owned(),
        })
    }
}

impl MailboxNode for FakeNode {
    async fn register(
        &mut self,
        mailbox: &MailboxId,
        key: &DeviceAuthKey,
    ) -> Result<(), TransportError> {
        let mut network = self.network.0.lock().unwrap();
        network.registered.insert((self.address.clone(), *mailbox));
        network
            .registered_keys
            .push(key.public_key().unwrap().serialize().to_vec());
        Ok(())
    }

    async fn put(&mut self, mailbox: &MailboxId, blob: Vec<u8>) -> Result<(), TransportError> {
        self.network.put_raw(&self.address, *mailbox, blob);
        Ok(())
    }

    async fn fetch(
        &mut self,
        mailbox: &MailboxId,
        key: &DeviceAuthKey,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let mut network = self.network.0.lock().unwrap();
        network
            .fetch_keys
            .push(key.public_key().unwrap().serialize().to_vec());
        let slot = (self.address.clone(), *mailbox);
        if !network.registered.contains(&slot) {
            return Err(TransportError::Rejected(ErrorCode::Denied));
        }
        Ok(network.blobs.get(&slot).cloned().unwrap_or_default())
    }
}

fn messenger(network: &FakeNetwork, seed: &[u8; 64]) -> Messenger<FakeNetwork> {
    let device = TestProfile::new().device_state();
    Messenger::with_device(
        network.clone(),
        device_account(seed, &device).unwrap(),
        Arc::new(device),
        Arc::new(TestClock),
    )
}

/// A messenger on the device whose state is `device`.
fn messenger_of(network: &FakeNetwork, device: DeviceState) -> Messenger<FakeNetwork> {
    Messenger::with_device(
        network.clone(),
        device_account(ALICE_SEED, &device).unwrap(),
        Arc::new(device),
        Arc::new(TestClock),
    )
}

/// The registration id in the documented bundle layout:
/// `version(1) | registration_id(4, big endian) | ...`.
fn registration_id_of(card: &ContactCard) -> u32 {
    let bytes = card.bundle().to_bytes().unwrap();
    u32::from_be_bytes(bytes[1..5].try_into().unwrap())
}

#[tokio::test]
async fn a_message_crosses_from_a_sender_on_one_node_to_a_receiver_on_another() {
    let network = FakeNetwork::default();
    let alice = messenger(&network, ALICE_SEED);
    let bob = messenger(&network, BOB_SEED);
    let (mut bob_inbox, bob_card) = bob.publish_inbox(NODE_B).await.unwrap();
    let (_alice_inbox, _alice_card) = alice.publish_inbox(NODE_A).await.unwrap();

    alice.send(&bob_card, MARKER).await.unwrap();
    let received = bob_inbox
        .receive(Duration::from_secs(5), Duration::from_millis(10))
        .await
        .unwrap();

    assert_eq!(received.as_slice(), MARKER);
}

#[tokio::test]
async fn the_node_holds_a_blob_of_the_first_bucket_without_the_plaintext() {
    let network = FakeNetwork::default();
    let alice = messenger(&network, ALICE_SEED);
    let bob = messenger(&network, BOB_SEED);
    let (_bob_inbox, bob_card) = bob.publish_inbox(NODE_B).await.unwrap();

    alice.send(&bob_card, MARKER).await.unwrap();

    let stored = network.stored(NODE_B);
    assert_eq!(stored.len(), 1);
    assert!(stored[0].len() <= 4 * 1024, "first bucket");
    assert!(
        !stored[0]
            .windows(MARKER.len())
            .any(|window| window == MARKER),
        "the node must hold ciphertext only"
    );
}

#[tokio::test]
async fn polling_does_not_deliver_the_same_message_twice() {
    let network = FakeNetwork::default();
    let alice = messenger(&network, ALICE_SEED);
    let bob = messenger(&network, BOB_SEED);
    let (mut bob_inbox, bob_card) = bob.publish_inbox(NODE_B).await.unwrap();
    alice.send(&bob_card, MARKER).await.unwrap();

    assert!(bob_inbox.poll().await.unwrap().is_some());
    assert!(bob_inbox.poll().await.unwrap().is_none());
}

#[tokio::test]
async fn a_blob_that_does_not_open_is_skipped_and_the_next_one_is_delivered() {
    let network = FakeNetwork::default();
    let alice = messenger(&network, ALICE_SEED);
    let bob = messenger(&network, BOB_SEED);
    let (mut bob_inbox, bob_card) = bob.publish_inbox(NODE_B).await.unwrap();
    network.put_raw(NODE_B, *bob_card.mailbox_id(), b"garbage".to_vec());
    alice.send(&bob_card, MARKER).await.unwrap();

    let received = bob_inbox.poll().await.unwrap();

    assert_eq!(received.unwrap().as_slice(), MARKER);
}

#[tokio::test]
async fn receiving_with_nothing_sent_times_out() {
    let network = FakeNetwork::default();
    let bob = messenger(&network, BOB_SEED);
    let (mut bob_inbox, _card) = bob.publish_inbox(NODE_B).await.unwrap();

    let result = bob_inbox
        .receive(Duration::from_millis(100), Duration::from_millis(10))
        .await;

    assert_eq!(result.err(), Some(SdkError::NothingReceived));
}

#[tokio::test]
async fn every_inbox_of_a_device_publishes_the_registration_id_of_its_device_state() {
    let network = FakeNetwork::default();
    let profile = TestProfile::new();
    let device = profile.device_state();
    let expected = device.registration_id().get();
    let alice = messenger_of(&network, device);

    let (_first_inbox, first_card) = alice.publish_inbox(NODE_A).await.unwrap();
    let (_second_inbox, second_card) = alice.publish_inbox(NODE_B).await.unwrap();

    assert_eq!(registration_id_of(&first_card), expected);
    assert_eq!(registration_id_of(&second_card), expected);
}

#[tokio::test]
async fn a_restarted_device_publishes_the_registration_id_it_had_before() {
    let network = FakeNetwork::default();
    let profile = TestProfile::new();
    let before = profile.device_state().registration_id();

    let reloaded = profile.device_state();
    let alice = messenger_of(&network, reloaded);
    let (_inbox, card) = alice.publish_inbox(NODE_A).await.unwrap();

    assert_eq!(registration_id_of(&card), before.get());
}

fn public_key_of(device: &DeviceState) -> Vec<u8> {
    device.auth_key().public_key().unwrap().serialize().to_vec()
}

#[tokio::test]
async fn two_inboxes_of_one_device_register_with_the_device_auth_key() {
    let network = FakeNetwork::default();
    let device = TestProfile::new().device_state();
    let expected = public_key_of(&device);
    let alice = messenger_of(&network, device);

    let (_first_inbox, _first_card) = alice.publish_inbox(NODE_A).await.unwrap();
    let (_second_inbox, _second_card) = alice.publish_inbox(NODE_B).await.unwrap();

    assert_eq!(network.registered_keys(), vec![expected.clone(), expected]);
}

#[tokio::test]
async fn every_receiver_of_a_device_reads_with_the_device_auth_key() {
    let network = FakeNetwork::default();
    let device = TestProfile::new().device_state();
    let expected = public_key_of(&device);
    let alice = messenger_of(&network, device);
    let (mut first_inbox, _first_card) = alice.publish_inbox(NODE_A).await.unwrap();
    let (mut second_inbox, _second_card) = alice.publish_inbox(NODE_B).await.unwrap();

    first_inbox.poll().await.unwrap();
    second_inbox.poll().await.unwrap();

    assert_eq!(network.fetch_keys(), vec![expected.clone(), expected]);
}

#[tokio::test]
async fn a_restarted_device_registers_its_inboxes_with_the_auth_key_it_had_before() {
    let network = FakeNetwork::default();
    let profile = TestProfile::new();
    let before = public_key_of(&profile.device_state());

    let alice = messenger_of(&network, profile.device_state());
    let (_inbox, _card) = alice.publish_inbox(NODE_A).await.unwrap();

    assert_eq!(network.registered_keys(), vec![before]);
}

#[tokio::test]
async fn devices_with_different_profiles_register_with_different_auth_keys() {
    let network = FakeNetwork::default();
    let first = messenger(&network, ALICE_SEED);
    let second = messenger(&network, BOB_SEED);

    let (_first_inbox, _first_card) = first.publish_inbox(NODE_A).await.unwrap();
    let (_second_inbox, _second_card) = second.publish_inbox(NODE_A).await.unwrap();

    let keys = network.registered_keys();
    assert_ne!(keys[0], keys[1]);
}

#[tokio::test]
async fn a_messenger_without_a_profile_uses_one_key_for_all_its_inboxes() {
    let network = FakeNetwork::default();
    let device = TestProfile::new().device_state();
    let profile_key = public_key_of(&device);
    let alice = Messenger::new(
        network.clone(),
        device_account(ALICE_SEED, &device).unwrap(),
        Arc::new(TestClock),
    );

    let (mut first_inbox, _first_card) = alice.publish_inbox(NODE_A).await.unwrap();
    let (_second_inbox, _second_card) = alice.publish_inbox(NODE_B).await.unwrap();
    first_inbox.poll().await.unwrap();

    let keys = network.registered_keys();
    assert_eq!(keys[0], keys[1]);
    assert_eq!(network.fetch_keys(), vec![keys[0].clone()]);
    assert_ne!(keys[0], profile_key, "the key is not the profile key");
}

#[test]
fn the_account_of_a_device_carries_the_registration_id_of_its_state() {
    let device = TestProfile::new().device_state();

    let account = device_account(ALICE_SEED, &device).unwrap();

    assert_eq!(account.registration_id(), device.registration_id());
}

#[test]
fn a_seed_that_is_not_canonical_is_refused_without_echoing_it() {
    let device = TestProfile::new().device_state();

    let error = device_account(b"SECRETSEED", &device).err().unwrap();

    assert!(matches!(error, SdkError::Core(_)));
    assert!(!error.to_string().contains("SECRETSEED"));
}
