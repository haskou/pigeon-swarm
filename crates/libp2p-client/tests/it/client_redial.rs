// SPDX-License-Identifier: AGPL-3.0-only
//! A client dials its node again when it has no connection (ADR 0034 section 2.4: a node closes a
//! connection that opens no stream within `--proof-deadline-secs`; real networks drop idle
//! connections too).
//!
//! The client connects at once and may send its first request much later, so the connection it
//! holds can be gone by then. The request must dial again on a new swarm with a new identity (a
//! reconnect is a new `PeerId`, ADR 0018 section 3.1), and a dial that fails stays an error.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use pigeon_crypto::{clock::Timer as _, mailbox_registration::MailboxRegistration};
use pigeon_libp2p_client::{offer::directory_offer, resolve::Admission, transport::Connection};
use pigeon_net::directory::codec::DirectoryClientCodec;
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_proto::directory::{DirectoryRequest, RecordKind};
use pigeon_sdk::{
    port::{NotifyError, OwnMailboxNode as _},
    protocol_floor::WireProtocol,
};

use crate::support::{TestProfile, TestSender, networks::network, node_process::NodeProcess};

/// The deadline the node gets in these tests, in seconds: the lowest it takes.
const DEADLINE_SECS: &str = "1";
/// Three times the deadline: the node has closed a connection that opened no stream.
const WAIT_PAST_DEADLINE: Duration = Duration::from_secs(3);

fn fetch() -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::DeviceList,
        account_id: [7; 32],
    }
}

async fn connect(address: &str) -> Connection<DirectoryClientCodec> {
    let offer = directory_offer(WireProtocol::Directory.newest()).unwrap();
    // The node is one that the test started: the low-level dial takes the typed admission.
    Connection::open(
        address,
        offer,
        Admission::Typed,
        pigeon_libp2p_client::transport::Access::public(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_client_that_waits_past_the_proof_deadline_before_its_first_request_is_answered() {
    let (_node, address) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--proof-deadline-secs", DEADLINE_SECS]);
    let mut connection = connect(&address).await;
    TokioTimer.sleep(WAIT_PAST_DEADLINE).await;
    let response = connection.request(fetch()).await;
    assert!(
        response.is_ok(),
        "the node answers on the connection dialed again: {response:?}"
    );
}

#[tokio::test]
async fn a_second_request_after_the_node_closed_the_connection_is_answered_too() {
    let (_node, address) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--proof-deadline-secs", DEADLINE_SECS]);
    let mut connection = connect(&address).await;
    TokioTimer.sleep(WAIT_PAST_DEADLINE).await;
    assert!(connection.request(fetch()).await.is_ok());
    assert!(connection.request(fetch()).await.is_ok());
}

#[tokio::test]
async fn a_dial_that_fails_stays_an_error_and_is_not_retried() {
    let (node, address) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--proof-deadline-secs", DEADLINE_SECS]);
    let mut connection = connect(&address).await;
    drop(node);
    let response = connection.request(fetch()).await;
    assert!(
        response.is_err(),
        "no node listens any more, so the dial fails: {response:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notify_stream_opens_on_the_connection_a_request_dialed_again() {
    let (_node, address) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--proof-deadline-secs", DEADLINE_SECS]);
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&network(), &SystemClock)
        .unwrap();
    let registration = MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    TokioTimer.sleep(WAIT_PAST_DEADLINE).await;
    own.register(&registration, TestSender::new().permit())
        .await
        .unwrap();
    // The stream opens on the connection that the register dialed, not on the closed first one.
    own.subscribe_mailbox(mailbox.mailbox_key()).await.unwrap();
}

#[tokio::test]
async fn the_peer_id_after_a_reconnect_differs_from_the_first() {
    let (_node, address) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--proof-deadline-secs", DEADLINE_SECS]);
    let mut connection = connect(&address).await;
    let first = connection.local_peer();
    TokioTimer.sleep(WAIT_PAST_DEADLINE).await;
    assert!(connection.request(fetch()).await.is_ok());
    let second = connection.local_peer();
    assert_ne!(first, second, "the new connection has a new identity");
    // The connection that stays up keeps its identity.
    assert!(connection.request(fetch()).await.is_ok());
    assert_eq!(connection.local_peer(), second);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notify_stream_asked_on_a_connection_the_node_closed_dials_again() {
    let (_node, address) =
        NodeProcess::busy_identities_and_mailboxes_with(&["--proof-deadline-secs", DEADLINE_SECS]);
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&network(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    TokioTimer.sleep(WAIT_PAST_DEADLINE).await;
    // The mailbox is not registered, so the node denies the subscribe; that answer comes from a
    // stream that opened on the connection dialed again.
    let outcome = own.subscribe_mailbox(mailbox.mailbox_key()).await;
    assert!(
        matches!(outcome, Err(NotifyError::Denied)),
        "the node answered the subscribe of the new connection: {outcome:?}"
    );
}
