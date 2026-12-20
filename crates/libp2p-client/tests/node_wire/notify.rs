// SPDX-License-Identifier: AGPL-3.0-only
//! The notify stream of a mailbox on the real wire (ADR 0036): a connection of the
//! own-mailbox class subscribes to a real `pigeon-node`, a `Put` of another connection
//! reaches it as a notice, and the refusals and the end come out as the typed answers
//! the receiver acts on. The keys, the subscribe proof and the node's checks are the
//! real ones; the one peer that is not a node is the raw responder, which serves no
//! notify protocol, for the protocol a node does not speak.
//!
//! Every wait is an event with a bound, never a sleep: a notice is awaited under a
//! timeout that only fails a test.

use std::time::Duration;

use pigeon_crypto::clock::timeout;
use pigeon_libp2p_client::libp2p_node::{ClassU, Libp2pNode};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_sdk::error::TransportError;
use pigeon_sdk::port::{NoticeEvent, NotifyError, OutboundNode as _, OwnMailboxNode as _};

use super::{MARKER, public, record_of};
use crate::support::{
    self, TestProfile, node_process::NodeProcess, raw_mailbox_responder::RawMailboxResponder,
};

/// A bound that only a broken notify stream reaches.
const BOUND: Duration = Duration::from_secs(20);

async fn notice_within_bound(own: &mut Libp2pNode<ClassU>) -> Option<NoticeEvent> {
    timeout(&TokioTimer, BOUND, own.next_mailbox_notice())
        .await
        .ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_to_a_mailbox_with_a_stream_up_is_a_notice_and_the_blob_is_there_to_read() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    let mut outbound = crate::support::connect_outbound(&address).await.unwrap();
    own.subscribe_mailbox(mailbox.mailbox_key()).await.unwrap();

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
    let event = notice_within_bound(&mut own).await;

    assert_eq!(event, Some(NoticeEvent::Notice));
    assert_eq!(
        own.fetch(mailbox.mailbox_key()).await.unwrap(),
        vec![MARKER.to_vec()],
        "the reads share the connection with the stream"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subscribe_with_the_key_of_a_mailbox_the_node_does_not_hold_is_denied() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let (profile, other_profile) = (TestProfile::new(), TestProfile::new());
    let registered = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let other = other_profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    own.register(&record_of(&registered), support::TestSender::new().permit())
        .await
        .unwrap();

    let refused = own.subscribe_mailbox(other.mailbox_key()).await;

    assert_eq!(refused, Err(NotifyError::Denied));
    // The same connection takes the right key afterwards: a refusal leaves no stream.
    assert_eq!(
        own.subscribe_mailbox(registered.mailbox_key()).await,
        Ok(())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_subscribe_on_a_connection_with_a_stream_is_refused_and_leaves_the_first_up() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    let mut outbound = crate::support::connect_outbound(&address).await.unwrap();
    own.subscribe_mailbox(mailbox.mailbox_key()).await.unwrap();

    let second = own.subscribe_mailbox(mailbox.mailbox_key()).await;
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

    let Err(NotifyError::Failed(TransportError::Request(cause))) = second else {
        panic!("{second:?}");
    };
    assert_eq!(
        cause.inner().to_string(),
        "the connection already holds a notify stream"
    );
    assert_eq!(
        notice_within_bound(&mut own).await,
        Some(NoticeEvent::Notice)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_serves_no_notify_protocol_is_unsupported() {
    let responder = RawMailboxResponder::start(Vec::new()).await;
    crate::support::type_node(responder.address());
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(responder.address())
        .await
        .unwrap();

    let refused = own.subscribe_mailbox(mailbox.mailbox_key()).await;

    assert_eq!(refused, Err(NotifyError::Unsupported));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_never_subscribed_reports_an_end_and_no_notice() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let mut own = crate::support::connect_own(&address).await.unwrap();

    assert_eq!(
        notice_within_bound(&mut own).await,
        Some(NoticeEvent::Ended)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_ends_when_its_node_goes_away() {
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    own.register(&record_of(&mailbox), support::TestSender::new().permit())
        .await
        .unwrap();
    own.subscribe_mailbox(mailbox.mailbox_key()).await.unwrap();

    drop(node);

    assert_eq!(
        notice_within_bound(&mut own).await,
        Some(NoticeEvent::Ended)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subscribe_on_a_connection_the_node_closed_fails_at_once_and_does_not_wait_for_its_bound()
{
    let node = NodeProcess::spawn();
    let address = node.address();
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&public(), &SystemClock)
        .unwrap();
    let mut own = crate::support::connect_own(&address).await.unwrap();
    drop(node);
    // A request that fails shows that the connection is known to be closed.
    assert!(own.fetch(mailbox.mailbox_key()).await.is_err());

    let refused = timeout(
        &TokioTimer,
        BOUND,
        own.subscribe_mailbox(mailbox.mailbox_key()),
    )
    .await;

    // The subscribe itself has 30 s; a failure inside the bound is the answer of the closed
    // connection, not the end of that wait.
    assert!(
        matches!(refused, Ok(Err(NotifyError::Failed(_)))),
        "{refused:?}"
    );
}
