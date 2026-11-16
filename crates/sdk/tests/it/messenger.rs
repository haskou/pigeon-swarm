// SPDX-License-Identifier: AGPL-3.0-only
//! PS-016, PS-501, PS-438: the messenger over an in-memory network. The
//! cryptography is the real one (the mailbox key, the write key and their proofs
//! through `pigeon-crypto`, a real profile with its sealed store); only the nodes
//! are stand-ins that keep registrations and blobs in maps and check every
//! proof. Every device is a real profile, made the way the product makes one
//! (Argon2id at the test cost of ADR 0002 section 2.3, so the module runs
//! outside the `argon2-heavy` group): a messenger exists only over a profile
//! (ADR 0011 section 2.6). The sending of a message is in `tests/it/send.rs`,
//! against the real node; the real node's mailbox protocol is in
//! `tests/node_wire.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_crypto::clock::Clock;
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_sdk::{
    MailboxVault as _, Messenger, NodeRoles, Profile,
    error::{SdkError, TransportError},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::support;
use support::fake_network::{Class, FakeNetwork};

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const NODE_A: &str = "node-a";
const NODE_B: &str = "node-b";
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

/// A device: a real profile and the folder it lives in.
struct Device {
    profile: Profile,
    _directory: tempfile::TempDir,
}

impl Device {
    fn new(seed: &[u8; 64]) -> Self {
        let (directory, profile, _authorization) = support::confirmed_profile_for_seed(seed);
        Self {
            profile,
            _directory: directory,
        }
    }

    /// A messenger of this device on `fake`.
    fn messenger(&self, fake: &FakeNetwork) -> Messenger<'_, FakeNetwork> {
        Messenger::new(fake.clone(), &self.profile, Arc::new(TestClock)).unwrap()
    }

    fn mailbox(&self, network: &NetworkId) -> OwnMailbox {
        self.profile
            .load(network)
            .unwrap()
            .expect("a stored mailbox")
    }
}

#[tokio::test]
async fn receiving_with_nothing_sent_times_out() {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let mut inbox = alice
        .messenger(&fake)
        .publish_inbox(&network(b"public"), &roles(&[NODE_A]))
        .await
        .unwrap();

    let outcome = inbox
        .receive(Duration::from_millis(50), MIN_RECEIVE_POLL_INTERVAL)
        .await;

    assert!(matches!(outcome, Err(SdkError::NothingReceived)));
}

#[tokio::test]
async fn the_mailbox_is_registered_with_a_mailbox_key_that_is_not_the_device_key() {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");

    let _inbox = alice
        .messenger(&fake)
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    let mailbox = alice.mailbox(&public);
    let held = fake
        .registration(NODE_A, &mailbox.mailbox_id())
        .expect("registered");
    assert_eq!(held.version(), 1);
    assert_ne!(
        held.mailbox_public_key().serialize(),
        alice
            .profile
            .device()
            .auth_key()
            .public_key()
            .unwrap()
            .serialize(),
        "the device authentication key is no mailbox key (ADR 0021 section 2.12)"
    );
}

#[tokio::test]
async fn two_networks_get_two_mailboxes_that_share_no_key_and_no_id() {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let (public, private) = (network(b"public"), network(b"private"));
    let messenger = alice.messenger(&fake);

    let _first = messenger
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();
    let _second = messenger
        .publish_inbox(&private, &roles(&[NODE_A]))
        .await
        .unwrap();

    let (first, second) = (alice.mailbox(&public), alice.mailbox(&private));
    assert_ne!(first.mailbox_id(), second.mailbox_id());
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
async fn a_second_publication_for_a_network_registers_nothing_again() {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");
    let _first = alice
        .messenger(&fake)
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();
    let registrations = |fake: &FakeNetwork| {
        fake.served()
            .iter()
            .filter(|served| served.request == "register")
            .count()
    };
    assert_eq!(registrations(&fake), 1);

    let _second = alice
        .messenger(&fake)
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await
        .unwrap();

    assert_eq!(registrations(&fake), 1, "the node already holds it");
    assert_eq!(alice.mailbox(&public).registration_version(), 1);
}

#[tokio::test]
async fn a_tombstone_at_the_registered_version_makes_the_owner_rotate_to_the_next_version() {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");
    let stored = alice.profile.create(&public, &TestClock).unwrap();
    let old_write_key = stored.write_key().public_key().unwrap().serialize();
    fake.plant_tombstone(NODE_A, &stored.mailbox_id(), 1);

    let _inbox = alice
        .messenger(&fake)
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
    let held = fake.registration(NODE_A, &rotated.mailbox_id()).unwrap();
    assert_eq!(held.version(), 2);
    assert_eq!(
        held.write_public_key().serialize(),
        rotated.write_key().public_key().unwrap().serialize()
    );
}

#[tokio::test]
async fn the_rotated_registration_travels_on_a_class_u_connection_only() {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");
    let stored = alice.profile.create(&public, &TestClock).unwrap();
    fake.plant_tombstone(NODE_A, &stored.mailbox_id(), 1);

    let _inbox = alice
        .messenger(&fake)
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
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");
    let stored = alice.profile.create(&public, &TestClock).unwrap();
    fake.plant_tombstone(NODE_A, &stored.mailbox_id(), 5);

    let result = alice
        .messenger(&fake)
        .publish_inbox(&public, &roles(&[NODE_A]))
        .await;

    assert_eq!(result.err(), Some(SdkError::RegistrationRefused));
}

#[tokio::test]
async fn a_closed_node_is_reported_as_closed_and_nothing_is_rotated() {
    let fake = FakeNetwork::default();
    fake.refuse_registrations(NODE_A, ErrorCode::RegistrationClosed);
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");

    let result = alice
        .messenger(&fake)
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
async fn registering_and_reading_use_class_u_and_the_intro_queue_class_n_never_the_same_connection()
{
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let mut inbox = alice
        .messenger(&fake)
        .publish_inbox(&network(b"public"), &roles(&[NODE_A, NODE_B]))
        .await
        .unwrap();
    inbox.poll().await.unwrap();

    let served = fake.served();
    for request in &served {
        let expected = if request.request == "read_intro" {
            Class::Outbound
        } else {
            Class::Own
        };
        assert_eq!(request.class, expected, "{request:?}");
    }
    assert!(served.iter().any(|served| served.request == "fetch"));
    assert!(served.iter().any(|served| served.request == "read_intro"));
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
async fn the_inbox_is_registered_on_the_class_u_node_and_the_intro_queue_is_read_on_the_class_n_node()
 {
    let fake = FakeNetwork::default();
    let alice = Device::new(ALICE_SEED);
    let public = network(b"public");
    let two_nodes = roles(&[NODE_A, NODE_B]);

    let mut inbox = alice
        .messenger(&fake)
        .publish_inbox(&public, &two_nodes)
        .await
        .unwrap();
    inbox.poll().await.unwrap();

    assert!(two_nodes.is_split());
    let mailbox = alice.mailbox(&public);
    assert!(fake.registration(NODE_A, &mailbox.mailbox_id()).is_some());
    assert!(
        fake.registration(NODE_B, &mailbox.mailbox_id()).is_none(),
        "the class N node never saw the mailbox"
    );
    for served in fake.served() {
        let expected = if served.class == Class::Own {
            NODE_A
        } else {
            NODE_B
        };
        assert_eq!(served.address, expected, "{served:?}");
    }
}
