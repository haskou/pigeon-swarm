// SPDX-License-Identifier: AGPL-3.0-only
//! PS-016, PS-501: the messenger over an in-memory network. The cryptography is
//! the real one (libsignal sessions through `pigeon-core`, the mailbox key, the
//! write key and their proofs through `pigeon-crypto`, a real sealed store);
//! only the nodes are stand-ins that keep registrations and blobs in maps and
//! check every proof. The real node is exercised by `tests/node_wire.rs` and by
//! the Docker e2e flows.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_crypto::clock::Clock;
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_sdk::{
    ContactCard, MailboxVault, Messenger, NodeRoles, SharedVault,
    device::device_account,
    error::{SdkError, TransportError},
};
use pigeon_store::{error::StoreError, own_mailboxes::OwnMailbox};

mod support;
use support::{
    TestProfile,
    fake_network::{Class, FakeNetwork},
};

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";
const NODE_A: &str = "node-a";
const NODE_B: &str = "node-b";
const MARKER: &[u8] = b"PS016-SDK-MARKER-9f2c41d7";
const NOW_SECONDS: u64 = 1_700_000_000;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW_SECONDS)
    }
}

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

fn roles(addresses: &[&str]) -> NodeRoles {
    let addresses: Vec<String> = addresses.iter().map(|a| (*a).to_owned()).collect();
    NodeRoles::choose(&addresses).unwrap()
}

/// A device with its own profile: its messenger and the vault of its keys.
struct Device {
    messenger: Messenger<FakeNetwork>,
    vault: SharedVault,
    /// Whether the vault records the registrations a node accepted.
    record_registrations: Arc<AtomicBool>,
    profile: TestProfile,
}

impl Device {
    fn new(fake: &FakeNetwork, seed: &[u8; 64]) -> Self {
        Self::on(fake, seed, TestProfile::new())
    }

    /// The device of `profile`, started again: a new messenger over the same
    /// database, the way a restart does.
    fn on(fake: &FakeNetwork, seed: &[u8; 64], profile: TestProfile) -> Self {
        let device = profile.device_state();
        let test_vault = profile.vault();
        let record_registrations = test_vault.registration_record_switch();
        let vault = SharedVault::new(test_vault);
        let messenger = Messenger::new(
            fake.clone(),
            device_account(seed, &device).unwrap(),
            vault.clone(),
            Arc::new(TestClock),
        );
        Self {
            messenger,
            vault,
            record_registrations,
            profile,
        }
    }

    fn restarted(self, fake: &FakeNetwork, seed: &[u8; 64]) -> Self {
        Self::on(fake, seed, self.profile)
    }

    fn mailbox(&self, network: &NetworkId) -> OwnMailbox {
        self.vault.load(network).unwrap().expect("a stored mailbox")
    }
}

#[tokio::test]
async fn a_message_crosses_from_a_sender_on_one_node_to_a_receiver_on_another() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    let (mut bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();
    let (_alice_inbox, _alice_card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();
    let bobs_mailbox = bob.mailbox(&public);

    alice
        .messenger
        .send(&bob_card, MARKER, bobs_mailbox.write_key())
        .await
        .unwrap();
    let received = bob_inbox
        .receive(Duration::from_secs(5), Duration::from_millis(10))
        .await
        .unwrap();

    assert_eq!(received.as_slice(), MARKER);
}

#[tokio::test]
async fn the_node_holds_a_blob_of_the_first_bucket_without_the_plaintext() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    let (_bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();

    alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox(&public).write_key())
        .await
        .unwrap();

    let stored = fake.stored(NODE_B);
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
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    let (mut bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();
    alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox(&public).write_key())
        .await
        .unwrap();

    assert!(bob_inbox.poll().await.unwrap().is_some());
    assert!(bob_inbox.poll().await.unwrap().is_none());
}

#[tokio::test]
async fn a_blob_that_does_not_open_is_skipped_and_the_next_one_is_delivered() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    let (mut bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();
    fake.put_raw(NODE_B, *bob_card.mailbox_id(), b"garbage".to_vec());
    alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox(&public).write_key())
        .await
        .unwrap();

    let received = bob_inbox.poll().await.unwrap();

    assert_eq!(received.unwrap().as_slice(), MARKER);
}

#[tokio::test]
async fn receiving_with_nothing_sent_times_out() {
    let fake = FakeNetwork::default();
    let bob = Device::new(&fake, BOB_SEED);
    let (mut bob_inbox, _card) = bob
        .messenger
        .publish_inbox(&network(b"public"), &roles(&[NODE_B]))
        .await
        .unwrap();

    let result = bob_inbox
        .receive(Duration::from_millis(100), Duration::from_millis(10))
        .await;

    assert_eq!(result.err(), Some(SdkError::NothingReceived));
}

#[tokio::test]
async fn a_write_with_a_key_that_is_not_the_current_write_key_is_denied_and_stores_nothing() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let carol = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let (_bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();
    carol
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();
    let someone_elses_write_key = carol.mailbox(&public);

    let result = alice
        .messenger
        .send(&bob_card, MARKER, someone_elses_write_key.write_key())
        .await;

    assert_eq!(
        result.err(),
        Some(SdkError::Transport(TransportError::Rejected(
            ErrorCode::Denied
        )))
    );
    assert_eq!(fake.stored(NODE_B), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn the_write_proof_carries_the_time_of_the_injected_clock() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    let (_bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();

    alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox(&public).write_key())
        .await
        .unwrap();

    assert_eq!(fake.write_timestamps(NODE_B), vec![NOW_SECONDS * 1000]);
}

// The mailbox key: a fresh key per network, never the device key.

#[tokio::test]
async fn the_mailbox_is_registered_with_a_mailbox_key_that_is_not_the_device_key() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");

    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    let device_key = alice
        .profile
        .device_state()
        .auth_key()
        .public_key()
        .unwrap()
        .serialize();
    let registered = fake.registration(NODE_A, card.mailbox_id()).unwrap();
    assert_ne!(
        registered.mailbox_public_key().serialize(),
        device_key,
        "the mailbox key is not the device authentication key"
    );
    assert_ne!(registered.write_public_key().serialize(), device_key);
    assert_eq!(
        registered.mailbox_public_key().serialize(),
        alice.mailbox(&public).mailbox_public_key().serialize()
    );
}

#[tokio::test]
async fn the_mailbox_id_of_the_card_is_the_hash_of_the_registered_mailbox_key() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");

    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    let registered = fake.registration(NODE_A, card.mailbox_id()).unwrap();
    assert_eq!(registered.mailbox_id(), *card.mailbox_id());
}

#[tokio::test]
async fn two_networks_get_two_mailboxes_that_share_no_key_and_no_id() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let private = network(b"private");

    let (_first, first_card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();
    let (_second, second_card) = alice
        .messenger
        .publish_inbox(&private, &roles(&[NODE_A]))
        .await
        .unwrap();

    let (first, second) = (alice.mailbox(&public), alice.mailbox(&private));
    assert_ne!(first_card.mailbox_id(), second_card.mailbox_id());
    assert_ne!(
        first.mailbox_public_key().serialize(),
        second.mailbox_public_key().serialize()
    );
    assert_ne!(
        first.write_key().public_key().unwrap().serialize(),
        second.write_key().public_key().unwrap().serialize()
    );
}

#[tokio::test]
async fn a_restarted_device_finds_its_mailbox_and_registers_nothing_again() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let (_inbox, first_card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();
    let registrations_before = fake
        .served()
        .iter()
        .filter(|served| served.request == "register")
        .count();

    let alice = alice.restarted(&fake, ALICE_SEED);
    let (_inbox, second_card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    assert_eq!(second_card.mailbox_id(), first_card.mailbox_id());
    let registrations_after = fake
        .served()
        .iter()
        .filter(|served| served.request == "register")
        .count();
    assert_eq!((registrations_before, registrations_after), (1, 1));
    assert_eq!(alice.mailbox(&public).registration_version(), 1);
}

#[tokio::test]
async fn a_stored_mailbox_the_node_does_not_hold_is_registered_at_its_version() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    // The device made the keys and stopped before it registered them.
    let stored = alice.vault.create(&public, &TestClock).unwrap();

    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    assert_eq!(card.mailbox_id(), &stored.mailbox_id());
    assert_eq!(
        fake.registration(NODE_A, card.mailbox_id())
            .unwrap()
            .version(),
        1
    );
    assert_eq!(alice.mailbox(&public).registration_version(), 1);
}

#[tokio::test]
async fn the_same_mailbox_is_registered_on_a_second_node_at_its_version() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let (_first, first_card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    let (_second, _second_card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();

    let on_second = fake.registration(NODE_B, first_card.mailbox_id()).unwrap();
    assert_eq!(on_second.version(), 1);
    assert_eq!(alice.mailbox(&public).registration_version(), 1);
}

#[tokio::test]
async fn a_registration_the_node_accepted_but_the_device_never_recorded_is_rotated_past() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    // The crash between the node's answer and the device's record of it.
    alice.record_registrations.store(false, Ordering::SeqCst);
    alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    // The next start sends version 1 again; the node holds it with other bytes
    // and refuses it, so the owner rotates once.
    let alice = alice.restarted(&fake, ALICE_SEED);
    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    assert_eq!(alice.mailbox(&public).registration_version(), 2);
    assert_eq!(
        fake.registration(NODE_A, card.mailbox_id())
            .unwrap()
            .version(),
        2
    );
}

// A damaged record of an accepted registration is an error, never "not
// registered": reading it as absent would send a fresh signature over a held
// version, be refused, and rotate the write key for nothing (ADR 0021
// section 2.6, PS-569).

/// The name the store gives to the record of `network` at `node_address`.
fn registered_record_name(network: &[u8], node_address: &str) -> String {
    use std::fmt::Write as _;
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    };
    format!(
        "mailbox.registered.v1.{}.{}",
        hex(network),
        hex(node_address.as_bytes())
    )
}

/// Plants `value` as the registered record of the stored mailbox, publishes the
/// inbox and checks the refusal: an error, no `register` request, and the
/// mailbox at the same version with the same write key.
async fn assert_a_planted_record_stops_the_registration(value: &[u8]) {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let stored = alice.vault.create(&public, &TestClock).unwrap();
    alice
        .profile
        .open_database()
        .put(&registered_record_name(b"public", NODE_A), value)
        .unwrap();

    let outcome = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await;

    assert!(matches!(
        outcome,
        Err(SdkError::Store(StoreError::OwnMailboxMalformed))
    ));
    let registrations = fake
        .served()
        .iter()
        .filter(|served| served.request == "register")
        .count();
    assert_eq!(registrations, 0, "nothing is sent on a damaged record");
    let after = alice.mailbox(&public);
    assert_eq!(after.registration_version(), stored.registration_version());
    assert_eq!(
        after.write_key().public_key().unwrap().serialize(),
        stored.write_key().public_key().unwrap().serialize(),
        "no rotation"
    );
}

#[tokio::test]
async fn a_malformed_registered_record_stops_the_registration_without_a_request_or_a_rotation() {
    assert_a_planted_record_stops_the_registration(&[1, 2, 3]).await;
}

#[tokio::test]
async fn a_registered_record_that_names_another_mailbox_stops_the_registration_without_a_request_or_a_rotation()
 {
    let mut other_mailbox = vec![1];
    other_mailbox.extend_from_slice(&[0xAA; 32]);
    other_mailbox.extend_from_slice(&1_u64.to_be_bytes());

    assert_a_planted_record_stops_the_registration(&other_mailbox).await;
}

// Rotation after a refusal (ADR 0021 section 2.3, "VersionNotAboveFloor").

#[tokio::test]
async fn a_tombstone_at_the_registered_version_makes_the_owner_rotate_to_the_next_version() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let stored = alice.vault.create(&public, &TestClock).unwrap();
    let old_write_key = stored.write_key().public_key().unwrap().serialize();
    fake.plant_tombstone(NODE_A, &stored.mailbox_id(), 1);

    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    let rotated = alice.mailbox(&public);
    assert_eq!(rotated.registration_version(), 2);
    assert_ne!(
        rotated.write_key().public_key().unwrap().serialize(),
        old_write_key,
        "a rotation makes a new write key"
    );
    let held = fake.registration(NODE_A, card.mailbox_id()).unwrap();
    assert_eq!(held.version(), 2);
    assert_eq!(
        held.write_public_key().serialize(),
        rotated.write_key().public_key().unwrap().serialize()
    );
}

#[tokio::test]
async fn the_rotated_registration_travels_on_a_class_u_connection_only() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let stored = alice.vault.create(&public, &TestClock).unwrap();
    fake.plant_tombstone(NODE_A, &stored.mailbox_id(), 1);

    alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    let registrations: Vec<_> = fake
        .served()
        .into_iter()
        .filter(|served| served.request == "register")
        .collect();
    assert_eq!(registrations.len(), 2, "the refused version and the next");
    assert!(
        registrations
            .iter()
            .all(|served| served.class == Class::Own)
    );
}

#[tokio::test]
async fn a_node_that_refuses_the_next_version_too_ends_in_a_typed_error() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");
    let stored = alice.vault.create(&public, &TestClock).unwrap();
    fake.plant_tombstone(NODE_A, &stored.mailbox_id(), 5);

    let result = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await;

    assert_eq!(result.err(), Some(SdkError::RegistrationRefused));
}

#[tokio::test]
async fn a_closed_node_is_reported_as_closed_and_nothing_is_rotated() {
    let fake = FakeNetwork::default();
    fake.refuse_registrations(NODE_A, ErrorCode::RegistrationClosed);
    let alice = Device::new(&fake, ALICE_SEED);
    let public = network(b"public");

    let result = alice
        .messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await;

    assert_eq!(
        result.err(),
        Some(SdkError::Transport(TransportError::Rejected(
            ErrorCode::RegistrationClosed
        )))
    );
    assert_eq!(alice.mailbox(&public).registration_version(), 1);
}

#[tokio::test]
async fn the_old_write_key_is_denied_after_a_rotation_and_the_new_one_is_taken() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    // The first write key, as a grantee that was given it still holds it.
    let first_version = bob.vault.create(&public, &TestClock).unwrap();
    fake.plant_tombstone(NODE_B, &first_version.mailbox_id(), 1);
    let (_bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();

    let fresh = alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox(&public).write_key())
        .await;
    let stale = alice
        .messenger
        .send(&bob_card, MARKER, first_version.write_key())
        .await;

    assert_eq!(fresh, Ok(()));
    assert_eq!(
        stale.err(),
        Some(SdkError::Transport(TransportError::Rejected(
            ErrorCode::Denied
        )))
    );
}

// Connection classes (ADR 0021 section 2.13).

#[tokio::test]
async fn registering_and_reading_use_class_u_and_writing_uses_class_n_never_the_same_connection() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let bob = Device::new(&fake, BOB_SEED);
    let public = network(b"public");
    let (mut bob_inbox, bob_card) = bob
        .messenger
        .publish_inbox(&public, &roles(&[NODE_B]))
        .await
        .unwrap();
    alice
        .messenger
        .send(&bob_card, MARKER, bob.mailbox(&public).write_key())
        .await
        .unwrap();
    bob_inbox.poll().await.unwrap();

    let served = fake.served();
    for request in &served {
        let expected = if request.request == "put" {
            Class::Outbound
        } else {
            Class::Own
        };
        assert_eq!(request.class, expected, "{request:?}");
    }
    for own in served.iter().filter(|s| s.class == Class::Own) {
        assert!(
            served
                .iter()
                .filter(|s| s.class == Class::Outbound)
                .all(|outbound| outbound.connection != own.connection),
            "one connection carried both classes"
        );
    }
}

#[tokio::test]
async fn the_inbox_is_registered_on_the_class_u_node_and_the_card_names_it() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let two_nodes = roles(&[NODE_A, NODE_B]);

    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&network(b"public"), &two_nodes)
        .await
        .unwrap();

    assert!(two_nodes.is_split());
    assert_eq!(card.node_address(), NODE_A);
    assert!(fake.registration(NODE_A, card.mailbox_id()).is_some());
    assert!(
        fake.registration(NODE_B, card.mailbox_id()).is_none(),
        "the class N node never saw the mailbox"
    );
    assert!(fake.served().iter().all(|served| served.address == NODE_A));
}

// The device state and the account.

/// The registration id in the documented bundle layout:
/// `version(1) | registration_id(4, big endian) | ...`.
fn registration_id_of(card: &ContactCard) -> u32 {
    let bytes = card.bundle().to_bytes().unwrap();
    u32::from_be_bytes(bytes[1..5].try_into().unwrap())
}

#[tokio::test]
async fn every_inbox_of_a_device_publishes_the_registration_id_of_its_device_state() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let expected = alice.profile.device_state().registration_id().get();

    let (_first_inbox, first_card) = alice
        .messenger
        .publish_inbox(&network(b"public"), &roles(&[NODE_A]))
        .await
        .unwrap();
    let (_second_inbox, second_card) = alice
        .messenger
        .publish_inbox(&network(b"private"), &roles(&[NODE_B]))
        .await
        .unwrap();

    assert_eq!(registration_id_of(&first_card), expected);
    assert_eq!(registration_id_of(&second_card), expected);
}

#[tokio::test]
async fn a_restarted_device_publishes_the_registration_id_it_had_before() {
    let fake = FakeNetwork::default();
    let alice = Device::new(&fake, ALICE_SEED);
    let before = alice.profile.device_state().registration_id();

    let alice = alice.restarted(&fake, ALICE_SEED);
    let (_inbox, card) = alice
        .messenger
        .publish_inbox(&network(b"public"), &roles(&[NODE_A]))
        .await
        .unwrap();

    assert_eq!(registration_id_of(&card), before.get());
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
