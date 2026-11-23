// SPDX-License-Identifier: AGPL-3.0-only
//! The transport limits of the node (PS-1215, ADR 0021 section 2.14, holder
//! SL-HOLD-PS1215 P1 to P4): the most streams one connection may hold (`V`, from
//! `--max-streams-per-connection`), the same bound on QUIC, no `ping`, and a
//! valid request that is answered while many streams negotiate nothing.
//!
//! The client is `common::raw_streams`, which opens streams a `libp2p` swarm
//! does not: streams that are negotiating and never finish.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use pigeon_net::mailbox_v1::protocol;
use pigeon_node::{
    mailbox_v1::replay::MemoryConfirmState,
    node::{NodeEvent, transport_stream_limit},
};

use crate::common::{
    WAIT, is_probe_answer, probe_request,
    raw_streams::{RawClient, ask, is_refused},
    served::{serve_v1, serve_v1_as},
};

/// How long a connection that must stay open is watched.
const WATCH: Duration = Duration::from_secs(2);

/// The cap the largest connection runs at (`--max-streams-per-connection`
/// accepts up to 99).
const LARGEST_CAP: usize = 99;

/// The default of `--max-streams-per-connection`: 4 for each protocol, so a
/// connection holds at most `V = 12` streams (ADR 0021 section 2.14).
const DEFAULT_CAP: usize = 4;

/// Streams the client keeps negotiating beside the valid request at the largest
/// cap: more than the default `V` of 12 and under the `V` of 202 at 99, as the
/// attack of the card holds the node's streams.
const STALLED: usize = 140;

/// The longest the valid request may take: under the 10 s the node waits for a
/// negotiation, so a stalled stream that has timed out cannot explain an answer.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_connection_over_the_stream_limit_is_closed() {
    // A node started without the flag: its default cap must reach the swarm.
    let node = serve_v1(&[]).await;
    let limit = transport_stream_limit(DEFAULT_CAP);
    assert_eq!(limit, 12, "the default cap of 4 streams");

    // Positive control: well under the limit the connection stays open.
    let mut client = RawClient::connect_tcp(&node.addr).await;
    let mut held = Vec::new();
    for _ in 0..limit - 8 {
        held.push(client.open_silent().await.unwrap());
    }
    assert!(
        !client.closed_within(WATCH).await,
        "{} streams are within the limit of {limit}",
        held.len()
    );

    // Over the limit: the node closes the connection, not just the stream.
    for _ in 0..limit + 4 {
        match client.open_silent().await {
            Ok(stream) => held.push(stream),
            Err(_) => break,
        }
    }
    assert!(
        client.closed_within(WAIT).await,
        "{} streams on one connection must close it",
        held.len()
    );
    eprintln!("closed after {} streams, limit V = {limit}", held.len());
}

#[tokio::test]
async fn a_ping_stream_is_refused_as_unsupported() {
    let node = serve_v1(&[]).await;
    let client = RawClient::connect_tcp(&node.addr).await;
    let ping = client.open().await.unwrap();
    assert!(
        is_refused(ping, "/ipfs/ping/1.0.0").await.unwrap(),
        "the node does not serve ping"
    );
    // The protocol it does serve is accepted on the same connection.
    let answer = ask(client.open().await.unwrap(), &protocol(), &probe_request())
        .await
        .unwrap();
    assert!(is_probe_answer(&answer));
}

#[tokio::test]
async fn a_valid_request_is_answered_beside_stalled_negotiations_at_cap_99() {
    let node = serve_v1(&["--max-streams-per-connection", "99"]).await;
    let limit = transport_stream_limit(LARGEST_CAP);
    assert_eq!(limit, 202);
    assert!(STALLED + 1 + 4 <= limit, "the stalled streams fit under V");

    let client = RawClient::connect_tcp(&node.addr).await;
    let mut stalled = Vec::new();
    for _ in 0..STALLED {
        stalled.push(client.open_silent().await.unwrap());
    }
    let started = Instant::now();
    let answer = tokio::time::timeout(
        ANSWER_WITHIN,
        ask(client.open().await.unwrap(), &protocol(), &probe_request()),
    )
    .await
    .expect("the request was not answered beside the stalled streams")
    .unwrap();
    assert!(is_probe_answer(&answer));
    eprintln!(
        "answered in {:?} beside {} stalled negotiations (V = {limit})",
        started.elapsed(),
        stalled.len()
    );
}

#[tokio::test]
async fn quic_holds_a_connection_to_the_stream_limit() {
    let (node, mut events) = serve_v1_as(
        &[
            "--max-streams-per-connection",
            "1",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
        ],
        std::sync::Arc::new(MemoryConfirmState::new()),
        libp2p::identity::Keypair::generate_ed25519(),
    )
    .await;
    let limit = transport_stream_limit(1);
    assert_eq!(limit, 6);
    let quic = loop {
        match tokio::time::timeout(WAIT, events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            NodeEvent::Listening(addr) if addr.to_string().contains("quic-v1") => {
                break addr;
            }
            _ => {}
        }
    };
    let client = RawClient::connect_quic(&quic).await;
    let mut held = Vec::new();
    for _ in 0..limit {
        held.push(client.open().await.unwrap());
    }
    // QUIC grants the node's limit of concurrent streams and no more: the next
    // stream waits for the node to free one. The default of 256 would open it.
    let seventh = tokio::time::timeout(WATCH, client.open()).await;
    assert!(
        seventh.is_err(),
        "a stream over the QUIC limit of {limit} was opened"
    );
    drop(node);
}
