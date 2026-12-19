// SPDX-License-Identifier: AGPL-3.0-only
//! The exchange on `/pigeon/node-proof/1` against an in-process node of the
//! public instance, over TCP and QUIC (ADR 0034 section 2.4). The node under
//! test holds the floor proof of the fixture identity A
//! (`common::served::serve_proof_node`); the peers are raw connections with
//! the fast keys of `common::proof_peer`, whose proofs are real floor proofs
//! ground outside the crate.
//!
//! What they pin: the listener verifies before it answers and answers nothing
//! on a refusal, it half-closes after its 9 bytes, and the deadline runs from
//! establishment, whatever was sent.

use std::time::{Duration, Instant};

use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};

use crate::common::{
    proof_peer::{
        FAST_34, FAST_77, FAST_153, FAST_252, PROOF_PROTOCOL, Wire, assert_answered, connect,
        exchange, negotiate, send_proof,
    },
    raw_streams::is_refused,
    served::serve_proof_node,
};

/// The deadline of these tests: short, and long enough that a loaded host does
/// not read a refusal close as a deadline close.
const DEADLINE: &[&str] = &["--proof-deadline-secs", "3"];

async fn a_floor_proof_is_answered_with_the_nodes_proof_and_the_end_of_the_stream(wire: Wire) {
    let node = serve_proof_node(DEADLINE).await;
    let mut client = connect(wire, node.addr(wire), &FAST_252.keypair()).await;
    let answer = send_proof(&client, &FAST_252.floor_proof()).await;
    // `send_proof` reads to the end of the stream: a listener that never
    // half-closes makes it time out.
    assert!(answer.is_ok(), "{wire:?}: {answer:?}");
    let answer = answer.unwrap();
    assert_eq!(answer.len(), 9, "{wire:?}");
    assert!(
        verify_node_proof(&node.key, &answer, PowDifficulty::FLOOR).is_ok(),
        "{wire:?}: the node answered a proof that does not verify for its own key"
    );
    // Node class: the deadline does not close it.
    assert!(
        !client.closed_within(Duration::from_secs(5)).await,
        "{wire:?}"
    );
}

#[tokio::test]
async fn a_floor_proof_is_answered_over_tcp() {
    a_floor_proof_is_answered_with_the_nodes_proof_and_the_end_of_the_stream(Wire::Tcp).await;
}

#[tokio::test]
async fn a_floor_proof_is_answered_over_quic() {
    a_floor_proof_is_answered_with_the_nodes_proof_and_the_end_of_the_stream(Wire::Quic).await;
}

/// `message` sent and half-closed: no byte comes back and the connection is
/// closed well before the deadline (any refusal closes at once).
async fn refused_at_once(wire: Wire, key: &crate::common::proof_peer::FastKey, message: &[u8]) {
    let node = serve_proof_node(&["--proof-deadline-secs", "30"]).await;
    let mut client = connect(wire, node.addr(wire), &key.keypair()).await;
    let answer = send_proof(&client, message).await.unwrap_or_default();
    assert!(
        answer.is_empty(),
        "{wire:?}: the node answered a refused proof: {answer:02x?}"
    );
    assert!(
        client.closed_within(Duration::from_secs(5)).await,
        "{wire:?}: a refused proof must close the connection at once"
    );
}

#[tokio::test]
async fn a_proof_below_the_floor_gets_no_answer_and_closes_the_connection() {
    for wire in [Wire::Tcp, Wire::Quic] {
        refused_at_once(wire, &FAST_252, &FAST_252.below_floor_proof()).await;
    }
}

#[tokio::test]
async fn the_floor_proof_of_another_key_is_refused() {
    for wire in [Wire::Tcp, Wire::Quic] {
        refused_at_once(wire, &FAST_252, &FAST_153.floor_proof()).await;
    }
}

#[tokio::test]
async fn a_ten_byte_message_is_refused() {
    let mut ten = FAST_252.floor_proof().to_vec();
    ten.push(0);
    for wire in [Wire::Tcp, Wire::Quic] {
        refused_at_once(wire, &FAST_252, &ten).await;
    }
}

#[tokio::test]
async fn a_long_message_is_refused() {
    let mut long = vec![0x01_u8; 65_536];
    long[..9].copy_from_slice(&FAST_252.floor_proof());
    refused_at_once(Wire::Tcp, &FAST_252, &long).await;
}

#[tokio::test]
async fn an_unknown_version_is_refused() {
    let mut other = FAST_252.floor_proof();
    other[0] = 0x02;
    for wire in [Wire::Tcp, Wire::Quic] {
        refused_at_once(wire, &FAST_252, &other).await;
    }
}

#[tokio::test]
async fn an_empty_and_an_eight_byte_message_that_end_are_refused() {
    refused_at_once(Wire::Tcp, &FAST_252, &[]).await;
    refused_at_once(Wire::Tcp, &FAST_252, &FAST_252.floor_proof()[..8]).await;
}

/// The connection is open at `deadline - margin` and closed by `deadline + slack`.
async fn closed_at_the_deadline(
    client: &mut crate::common::raw_streams::RawClient,
    started: Instant,
) {
    let deadline = Duration::from_secs(3);
    let early = deadline.saturating_sub(Duration::from_millis(1_500));
    assert!(
        !client
            .closed_within(early.saturating_sub(started.elapsed()))
            .await,
        "closed before the deadline"
    );
    assert!(
        client.closed_within(Duration::from_secs(6)).await,
        "not closed at the deadline"
    );
}

#[tokio::test]
async fn a_connection_that_opens_no_stream_is_closed_at_the_deadline() {
    for wire in [Wire::Tcp, Wire::Quic] {
        let node = serve_proof_node(DEADLINE).await;
        let started = Instant::now();
        let mut client = connect(wire, node.addr(wire), &FAST_252.keypair()).await;
        closed_at_the_deadline(&mut client, started).await;
        assert_eq!(
            client.inbound_streams_seen(),
            0,
            "{wire:?}: the node asked for a proof"
        );
    }
}

#[tokio::test]
async fn a_proof_stream_that_stalls_after_eight_bytes_is_closed_at_the_deadline() {
    for wire in [Wire::Tcp, Wire::Quic] {
        let node = serve_proof_node(DEADLINE).await;
        let started = Instant::now();
        let mut client = connect(wire, node.addr(wire), &FAST_252.keypair()).await;
        let negotiated = negotiate(client.open().await.unwrap(), PROOF_PROTOCOL).await;
        assert!(
            negotiated.is_ok(),
            "{wire:?}: the node does not offer the proof protocol"
        );
        let stream = negotiated.unwrap();
        // Eight bytes, no end of stream: the reader waits, the deadline decides.
        let answer = exchange(
            stream,
            &FAST_252.floor_proof()[..8],
            false,
            Duration::from_secs(8),
        )
        .await;
        assert!(answer.map_or(true, |bytes| bytes.is_empty()), "{wire:?}");
        // The stream ended because the connection was closed, and not before the
        // deadline.
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(2_500),
            "{wire:?}: closed before the deadline, after {took:?}"
        );
        assert!(
            client.closed_within(Duration::from_secs(3)).await,
            "{wire:?}"
        );
    }
}

#[tokio::test]
async fn a_first_stream_of_identify_is_refused_and_the_connection_closed_at_the_deadline() {
    let node = serve_proof_node(DEADLINE).await;
    let started = Instant::now();
    let mut client = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_252.keypair()).await;
    assert!(
        is_refused(client.open().await.unwrap(), "/ipfs/id/1.0.0")
            .await
            .unwrap()
    );
    closed_at_the_deadline(&mut client, started).await;
}

#[tokio::test]
async fn a_node_that_accepts_29_bits_refuses_a_28_bit_proof_and_takes_a_29_bit_one() {
    // The node grinds its own proof at max(accepted, own) = 29 bits: the
    // fixture identity A has a 29-bit nonce below 2^24 (fixture rule).
    let args = [
        "--accepted-pow-difficulty",
        "29",
        "--proof-deadline-secs",
        "30",
    ];
    let node = serve_proof_node(&args).await;
    let exact_28 = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_77.keypair()).await;
    let answer = send_proof(&exact_28, &FAST_77.floor_proof())
        .await
        .unwrap_or_default();
    assert!(
        answer.is_empty(),
        "a 28-bit proof was answered at accepted 29"
    );
    let bits_29 = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_34.keypair()).await;
    let answer = assert_answered(&bits_29, &FAST_34).await;
    assert!(
        verify_node_proof(&node.key, &answer, PowDifficulty::new(29).unwrap()).is_ok(),
        "the node demands 29 bits and must hold at least 29 itself"
    );
}

#[tokio::test]
async fn a_second_proof_stream_on_a_node_class_connection_is_refused() {
    let node = serve_proof_node(DEADLINE).await;
    let client = connect(Wire::Tcp, node.addr(Wire::Tcp), &FAST_252.keypair()).await;
    assert_answered(&client, &FAST_252).await;
    assert!(
        is_refused(client.open().await.unwrap(), PROOF_PROTOCOL)
            .await
            .unwrap()
    );
}
