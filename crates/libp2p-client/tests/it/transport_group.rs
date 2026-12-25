// SPDX-License-Identifier: AGPL-3.0-only
//! The secure channel of the client over TCP: TLS with X25519MLKEM768 and nothing else (ADR 0004
//! section 6, ADR 0012 section 2.1). A real `Libp2pNode` dials a peer that reads the negotiated
//! group, and a peer that refuses TLS, as a node with `/noise` alone does.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    time::Duration,
};

use libp2p::{
    PeerId, futures::StreamExt as _, identity::Keypair, multiaddr::Protocol, swarm::SwarmEvent,
};
use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;

use crate::support::{connect_own, type_node};

#[path = "../../../node/tests/integration/transport_group/group_reader.rs"]
mod group_reader;

use group_reader::{HYBRID_GROUP, group_reading_peer};

/// How long a peer waits for the client; the loopback answers in milliseconds.
const ANSWER: Duration = Duration::from_secs(10);
/// The opening line of `multistream-select`: its length, then the protocol name.
const MULTISTREAM_HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
/// The proposal of libp2p TLS as `multistream-select` writes it.
const TLS_PROPOSAL: &[u8] = b"\x0b/tls/1.0.0\n";
/// The refusal of a proposal.
const NOT_AVAILABLE: &[u8] = b"\x03na\n";
/// The first bytes of a TLS handshake record, which a dialer with one proposal sends unasked.
const TLS_HANDSHAKE_RECORD: &[u8] = b"\x16\x03";

#[tokio::test]
async fn the_client_negotiates_x25519mlkem768() {
    let (mut peer, mut groups) =
        group_reading_peer(Keypair::ed25519_from_bytes([0x41; 32]).unwrap());
    peer.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = peer.select_next_some().await {
            break address.with(Protocol::P2p(*peer.local_peer_id()));
        }
    };
    let address = address.to_string();
    let peer = tokio::spawn(async move {
        loop {
            peer.select_next_some().await;
        }
    });
    type_node(&address);

    let connection = connect_own(&address).await.map(|_| ());

    assert!(connection.is_ok(), "no connection: {connection:?}");
    let group = timeout(&TokioTimer, ANSWER, groups.recv()).await;
    assert_eq!(group.unwrap().as_deref(), Some(HYBRID_GROUP));
    peer.abort();
}

/// Whether `sent` holds the opening line and one whole proposal.
fn holds_a_proposal(sent: &[u8]) -> bool {
    sent.strip_prefix(MULTISTREAM_HEADER)
        .and_then(|rest| rest.split_first())
        .is_some_and(|(length, line)| line.len() >= usize::from(*length))
}

/// Accepts one connection, answers `na` to the first proposal and returns every byte the client
/// sent until it closed.
fn refuse_the_first_proposal(listener: &TcpListener) -> Vec<u8> {
    let (mut stream, _): (TcpStream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(ANSWER)).unwrap();
    let mut sent = Vec::new();
    let mut buffer = [0_u8; 4096];
    while !holds_a_proposal(&sent) {
        let count = stream.read(&mut buffer).unwrap();
        assert_ne!(count, 0, "the client closed before it proposed a protocol");
        sent.extend_from_slice(&buffer[..count]);
    }
    stream
        .write_all(&[MULTISTREAM_HEADER, NOT_AVAILABLE].concat())
        .unwrap();
    // The client closes with bytes unread on either side, which may end in a reset.
    let _ = stream.read_to_end(&mut sent);
    sent
}

#[tokio::test]
async fn a_node_that_offers_only_noise_is_not_connected_to() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", PeerId::random());
    let node = tokio::task::spawn_blocking(move || refuse_the_first_proposal(&listener));
    type_node(&address);

    let connection = connect_own(&address).await.map(|_| ());

    let sent = node.await.unwrap();
    let text = String::from_utf8_lossy(&sent);
    assert!(!text.contains("/noise"), "the client proposed /noise");
    let after_tls = sent
        .strip_prefix(MULTISTREAM_HEADER)
        .and_then(|rest| rest.strip_prefix(TLS_PROPOSAL));
    let after_tls = after_tls.unwrap_or_else(|| panic!("the client did not propose TLS: {text:?}"));
    assert!(
        after_tls.is_empty() || after_tls.starts_with(TLS_HANDSHAKE_RECORD),
        "the client proposed another protocol after TLS: {text:?}"
    );
    assert!(connection.is_err(), "a refused proposal gave a connection");
}
