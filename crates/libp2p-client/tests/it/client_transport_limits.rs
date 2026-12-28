// SPDX-License-Identifier: AGPL-3.0-only
//! The wiring of the client connection (ADR 0021 section 2.14, "The client connection"): a real
//! `Libp2pDirectoryNode` (so `build_swarm` of the crate) dials a raw peer that opens streams to it,
//! and the peer counts what the client accepts.
//!
//! `build_swarm` hands the windows of `TransportWindows::CLIENT` to `yamux` and to QUIC in two
//! closures that no mutant of `cargo-mutants` can replace, and the builders themselves are pinned in
//! `pigeon-net`. These tests are the only ones that fail when a transport of the client goes back to
//! a library default (512 `yamux` streams, 256 QUIC streams).
//!
//! The peer opens streams and writes the opening line of `multistream-select` on each, so the
//! client holds every one of them in negotiation (the node answers on the protocol line, which
//! the peer never sends).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use libp2p::{
    core::muxing::SubstreamBox,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    identity::Keypair,
};

use crate::raw_peer::{
    ANSWER, MULTISTREAM_HEADER, RawPeer, quic_transport, tcp_transport, timeout,
};

/// The streams a client connection holds on `yamux` (`Vc`, ADR 0021 section 2.14).
const CLIENT_TCP_STREAMS: usize = 3;
/// The time the peer waits for a stream the client does not allow, which no library default would
/// make it wait for.
const REFUSAL: Duration = Duration::from_secs(2);

/// Writes the opening line on a stream and reports whether the client answers with its own: it
/// does when it holds the stream in negotiation.
async fn client_answers(stream: &mut SubstreamBox, wait: Duration) -> bool {
    stream.write_all(MULTISTREAM_HEADER).await.unwrap();
    stream.flush().await.unwrap();
    let mut line = [0_u8; 32];
    matches!(timeout(wait, stream.read(&mut line)).await, Ok(Ok(read)) if read > 0)
}

#[tokio::test]
async fn a_client_on_tcp_holds_three_streams_of_a_node_and_refuses_the_fourth() {
    let key = Keypair::generate_ed25519();
    let (address, peer) = RawPeer::listen(
        tcp_transport(&key),
        key.public().to_peer_id(),
        "/ip4/127.0.0.1/tcp/0",
    )
    .await;
    crate::support::type_node(&address);
    let _client = crate::support::connect_directory(&address).await.unwrap();
    let peer = peer.await.unwrap();

    // The first three streams are accepted and held in negotiation.
    let mut held = Vec::new();
    for index in 0..CLIENT_TCP_STREAMS {
        let mut stream = peer.open().await;
        assert!(
            client_answers(&mut stream, ANSWER).await,
            "stream {} of the node is accepted",
            index + 1
        );
        held.push(stream);
    }
    // The fourth meets the go-away of `yamux`: the client never answers it. With the library
    // default of 512 streams it would.
    let mut fourth = peer.open().await;
    assert!(
        !client_answers(&mut fourth, REFUSAL).await,
        "stream 4 of the node is refused"
    );
}

#[tokio::test]
async fn a_client_on_quic_lets_a_node_open_no_stream() {
    let key = Keypair::generate_ed25519();
    let (address, peer) = RawPeer::listen(
        quic_transport(&key),
        key.public().to_peer_id(),
        "/ip4/127.0.0.1/udp/0/quic-v1",
    )
    .await;
    crate::support::type_node(&address);
    let _client = crate::support::connect_directory(&address).await.unwrap();
    let peer = peer.await.unwrap();

    // The node opens no stream to a client (`Ic` is 0): the first one waits for stream
    // credit that the client does not give. With the library default of 256 streams it
    // opens at once.
    assert!(
        timeout(REFUSAL, peer.open()).await.is_err(),
        "stream 1 of the node is blocked"
    );
}
