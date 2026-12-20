// SPDX-License-Identifier: AGPL-3.0-only
//! The real wire: the `sdk` against the real `pigeon-node` binary over TCP on
//! the loopback address. The cryptography is the real one on both sides (the
//! mailbox key, the write key and their proofs; a real sealed store); nothing
//! is a stand-in. The cases that need a node to misbehave are in
//! `tests/it/messenger.rs` of `pigeon-sdk`, over an in-memory network. Every
//! profile derives at the test cost of ADR 0002 section 2.3, so the binary runs
//! outside the `argon2-heavy` group; the node stays the real one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::{
    Messenger, NodeRoles, Profile,
    error::{SdkError, TransportError},
    port::{OutboundNode as _, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;

mod support;
use support::networks::network as public;
use support::{TestProfile, node_process::NodeProcess};

// The intro queue of a device. Separate files in this binary, so the node and
// the helpers above are shared and no new test binary is made.
#[path = "node_wire/intro.rs"]
mod intro;
#[path = "node_wire/intro_misbehaving_peer.rs"]
mod intro_misbehaving_peer;
// The notify stream of a mailbox.
#[path = "node_wire/notify.rs"]
mod notify;
// The receiver that confirms what it is done with.
#[path = "node_wire/receiver.rs"]
mod receiver;
// A node that admits new mailboxes by token.
#[path = "node_wire/admission.rs"]
mod admission;
// The first request of a fresh connection.
#[path = "node_wire/first_request.rs"]
mod first_request;

const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const MARKER: &[u8] = b"NODE-WIRE-MARKER-3b7e90a2";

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

/// The profile of `seed` in a folder of its own, made the way the product makes
/// one (Argon2id at the test cost of ADR 0002 section 2.3), and the clock a
/// messenger over it reads.
fn profile_of(seed: &[u8; 64]) -> (tempfile::TempDir, Profile) {
    let (directory, profile, _authorization) = support::confirmed_profile_for_seed(seed);
    (directory, profile)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_is_registered_written_and_read_with_its_own_keys_on_a_real_node() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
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
            support::now_ms(),
            support::TestSender::new().permit().into(),
        )
        .await
        .unwrap();
    let blobs = own.fetch(mailbox.mailbox_key()).await.unwrap();

    assert_eq!(blobs, vec![MARKER.to_vec()]);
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
    let registered = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let other = other_profile
        .create_mailbox_for_test(&public(), &SystemClock)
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
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let stranger = stranger_profile
        .create_mailbox_for_test(&public(), &SystemClock)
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
            support::now_ms(),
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
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = Libp2pNode::<ClassU>::connect(&address).await.unwrap();
    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    let mut outbound = Libp2pNode::<ClassN>::connect(&address).await.unwrap();
    let an_hour_ago = support::now_ms() - 3_600_000;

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
    assert!(node_time_ms.abs_diff(support::now_ms()) < 60_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_closed_to_new_mailboxes_is_reported_as_closed_and_the_owner_does_not_rotate() {
    let node = NodeProcess::spawn_with(&[]);
    let address = node.address();
    let (_directory, bob) = profile_of(BOB_SEED);
    let messenger = Messenger::new(Libp2pConnector, &bob, Arc::new(SystemClock)).unwrap();

    let result = messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await;

    assert_eq!(
        result.err(),
        Some(SdkError::Transport(TransportError::Rejected(
            ErrorCode::RegistrationClosed
        )))
    );
    let stored = bob.mailbox_for_test(&public()).unwrap().expect("a mailbox");
    assert_eq!(stored.registration_version(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_finds_the_mailbox_registered_and_the_node_still_serves_it_with_the_same_keys() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let (directory, bob) = profile_of(BOB_SEED);
    let first_id = {
        let messenger = Messenger::new(Libp2pConnector, &bob, Arc::new(SystemClock)).unwrap();
        let _inbox = messenger
            .publish_inbox(&public(), &roles(&[&address]))
            .await
            .unwrap();
        bob.mailbox_for_test(&public())
            .unwrap()
            .expect("a mailbox")
            .mailbox_id()
    };
    drop(bob);

    // The restart: the same file, opened again.
    let bob = Profile::open_existing_in(
        &directory.path().join("confirmation.db"),
        support::CONFIRMATION_PASSWORD,
        &support::test_cost_environment(),
    )
    .unwrap();
    let messenger = Messenger::new(Libp2pConnector, &bob, Arc::new(SystemClock)).unwrap();
    let mut inbox = messenger
        .publish_inbox(&public(), &roles(&[&address]))
        .await
        .unwrap();

    let stored = bob.mailbox_for_test(&public()).unwrap().expect("a mailbox");
    assert_eq!(stored.mailbox_id(), first_id);
    assert_eq!(stored.registration_version(), 1);
    // The node serves the mailbox to its own key: the read of the mailbox is
    // answered, empty. `Receiver::poll` also reads the intro queue, which this
    // node serves only for a device that published its records, and this
    // profile never did, so the node answers that read `DENIED`: one source
    // refused, the other answered, the poll is `Ok(None)` and the refusal is
    // reported by the receiver, not lost.
    assert!(inbox.poll().await.unwrap().is_none());
    assert_eq!(inbox.last_mailbox_error(), None);
    assert_eq!(
        inbox.last_intro_error(),
        Some(&TransportError::Rejected(ErrorCode::Denied))
    );
}
