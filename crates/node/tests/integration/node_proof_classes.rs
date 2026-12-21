// SPDX-License-Identifier: AGPL-3.0-only
//! The connection classes of the public instance (ADR 0034 section 2.4, the
//! table): the client class, which is never asked for a proof and opens only
//! client protocols; the node class; a second connection of a verified peer,
//! which has its own class; and the node's own dial, which never becomes a
//! client class. The node opens no stream on a client-class connection; the
//! positive control shows that it does open Identify on a node-class one, so a
//! zero count is not a broken counter.

use std::time::Duration;

use crate::common::{
    WAIT, is_probe_answer, probe_request,
    proof_peer::{FAST_153, FAST_252, PROOF_PROTOCOL, Wire, assert_answered, connect},
    raw_streams::{ask, is_refused},
    scripted_peer::{ScriptedAnswer, ScriptedPeer},
    served::serve_proof_node,
    test_keypair,
};

const MAILBOX: &str = "/pigeon/mailbox/1";
/// Every protocol a client-class connection must refuse.
const REFUSED_ON_CLIENT: [&str; 4] = [
    "/ipfs/id/1.0.0",
    "/ipfs/id/push/1.0.0",
    "/ipfs/kad/1.0.0",
    PROOF_PROTOCOL,
];

/// A client: a fresh key, a mailbox request as its first stream.
async fn client_class(
    wire: Wire,
    node: &crate::common::served::ProofNode,
) -> crate::common::raw_streams::RawClient {
    let client = connect(wire, node.addr(wire), &test_keypair()).await;
    let answer = ask(
        client.open().await.unwrap(),
        &libp2p::StreamProtocol::new(MAILBOX),
        &probe_request(),
    )
    .await;
    assert!(
        answer.as_ref().is_ok_and(is_probe_answer),
        "{wire:?}: {answer:?}"
    );
    client
}

#[tokio::test]
async fn a_client_is_served_without_a_proof_and_is_never_asked_for_one() {
    for wire in [Wire::Tcp, Wire::Quic] {
        let node = serve_proof_node(&["--proof-deadline-secs", "2"]).await;
        let mut client = client_class(wire, &node).await;
        // Past the deadline: a client-class connection stays.
        assert!(
            !client.closed_within(Duration::from_secs(4)).await,
            "{wire:?}"
        );
        assert_eq!(
            client.inbound_streams_seen(),
            0,
            "{wire:?}: the node opened a stream (a proof request or Identify) towards a client"
        );
    }
}

#[tokio::test]
async fn a_client_class_connection_refuses_identify_kademlia_and_the_proof() {
    for wire in [Wire::Tcp, Wire::Quic] {
        let node = serve_proof_node(&[]).await;
        let client = client_class(wire, &node).await;
        for protocol in REFUSED_ON_CLIENT {
            assert!(
                is_refused(client.open().await.unwrap(), protocol)
                    .await
                    .unwrap(),
                "{wire:?}: {protocol} on a client-class connection"
            );
        }
    }
}

#[tokio::test]
async fn the_node_opens_identify_on_a_node_class_connection_and_nothing_on_a_client_one() {
    let node = serve_proof_node(&[]).await;
    let peer = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_252.keypair()).await;
    assert_answered(&peer, &FAST_252).await;
    let client = client_class(Wire::Tcp, &node).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while peer.inbound_streams_seen() == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        peer.inbound_streams_seen() >= 1,
        "positive control: the node opens Identify once the node class holds"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(client.inbound_streams_seen(), 0);
}

#[tokio::test]
async fn a_second_connection_of_a_verified_peer_has_its_own_class() {
    let node = serve_proof_node(&[]).await;
    let first = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_252.keypair()).await;
    assert_answered(&first, &FAST_252).await;
    // Same key, a new connection whose first stream is a client request.
    let second = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_252.keypair()).await;
    let answer = ask(
        second.open().await.unwrap(),
        &libp2p::StreamProtocol::new(MAILBOX),
        &probe_request(),
    )
    .await;
    assert!(answer.as_ref().is_ok_and(is_probe_answer), "{answer:?}");
    for protocol in REFUSED_ON_CLIENT {
        assert!(
            is_refused(second.open().await.unwrap(), protocol)
                .await
                .unwrap(),
            "{protocol} on the client-class connection of a verified peer"
        );
    }
    // The first connection keeps its node class.
    assert!(
        !is_refused(first.open().await.unwrap(), "/ipfs/id/1.0.0")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn the_node_closes_its_dial_to_a_configured_peer_that_answers_without_a_proof() {
    for answer in [
        ScriptedAnswer::Nothing,
        ScriptedAnswer::Bytes(FAST_153.floor_proof()[..8].to_vec()),
        ScriptedAnswer::Bytes(FAST_153.below_floor_proof().to_vec()),
        ScriptedAnswer::Bytes(FAST_252.floor_proof().to_vec()), // another key's proof
    ] {
        let peer = ScriptedPeer::listen(&FAST_153.keypair(), answer.clone()).await;
        let node = serve_proof_node(&[
            "--peer",
            &peer.dial_address().to_string(),
            "--proof-deadline-secs",
            "30",
        ])
        .await;
        let request = peer.first_request(WAIT).await;
        assert_eq!(
            request.len(),
            9,
            "{answer:?}: the node sent no proof as the dialer"
        );
        assert!(
            pigeon_crypto::node_pow::verify_node_proof(
                &node.key,
                &request,
                pigeon_crypto::node_pow::PowDifficulty::FLOOR
            )
            .is_ok(),
            "{answer:?}: the dialer's proof does not verify for the node's key"
        );
        assert!(
            peer.closed_within(Duration::from_secs(5)).await,
            "{answer:?}"
        );
    }
}

#[tokio::test]
async fn the_node_keeps_its_dial_to_a_configured_peer_that_answers_a_floor_proof() {
    let peer = ScriptedPeer::listen(
        &FAST_153.keypair(),
        ScriptedAnswer::Bytes(FAST_153.floor_proof().to_vec()),
    )
    .await;
    let _node = serve_proof_node(&[
        "--peer",
        &peer.dial_address().to_string(),
        "--proof-deadline-secs",
        "2",
    ])
    .await;
    let _ = peer.first_request(WAIT).await;
    assert!(!peer.closed_within(Duration::from_secs(4)).await);
}

#[tokio::test]
async fn the_nodes_own_dial_never_becomes_client_class() {
    // The configured peer opens a mailbox stream on the node's dial instead of
    // answering the proof: an outbound connection has no client class.
    let peer = ScriptedPeer::listen(&FAST_153.keypair(), ScriptedAnswer::OpenMailboxInstead).await;
    let _node = serve_proof_node(&[
        "--peer",
        &peer.dial_address().to_string(),
        "--proof-deadline-secs",
        "2",
    ])
    .await;
    assert!(peer.mailbox_stream_refused(WAIT).await);
    assert!(peer.closed_within(Duration::from_secs(6)).await);
}
