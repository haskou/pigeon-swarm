// SPDX-License-Identifier: AGPL-3.0-only
//! The rule "negotiation only inside the authenticated channel" (ADR 0012 section 10.3, Wire
//! protocols (V10); rule AG5): a protocol id proposed in `multistream-select` on the bare TCP
//! connection, before the secure-channel handshake (libp2p TLS), is not accepted, and no Pigeon
//! protocol handler runs. The same holds for `/noise`: TLS is the one secure channel of a node.
//!
//! The node is the real one: the swarm of `node_swarm` with the defaults of `Config`. The client
//! is a raw TCP stream that writes the opening line of `multistream-select` and one proposal. The
//! first protocol a node accepts on a bare connection is its security protocol, so a proposal of a
//! product id gets `na` or a close; a proposal of the security protocol is accepted, which is the
//! negative control: it shows that the test can see an accepted proposal.

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use clap::Parser as _;
use libp2p::{futures::StreamExt as _, swarm::SwarmEvent};
use pigeon_node::{config::Config, node::NodeSwarm};
use pigeon_proto::{directory, mailbox_v1};
use tokio::net::TcpStream;

use crate::common::{WAIT, client_swarm::node_swarm, fixture::next_node_identity};

/// The opening line of `multistream-select`: its length, then the protocol name.
const MULTISTREAM_HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
/// How long the node is driven after the proposal: well past the time it needs to answer on the
/// loopback, well under the handshake timeout.
const LISTEN: Duration = Duration::from_millis(1_500);
/// The security protocol of the TCP transport.
const TLS_ID: &str = "/tls/1.0.0";
/// The secure channel of `libp2p` that no Pigeon peer offers: its key exchange is classical.
const NOISE_ID: &str = "/noise";

/// The swarm of `node_swarm` with the defaults of `Config`, listening on the loopback; its TCP
/// address.
pub async fn start_node_swarm() -> (NodeSwarm, SocketAddr) {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    let mut node = node_swarm(
        &next_node_identity(),
        config.request_timeout(),
        config.idle_connection_timeout(),
        config.gate_config().unwrap(),
        config.streams_per_connection_cap(),
    );
    node.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let port = tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                let text = address.to_string();
                let port = text.split('/').nth(4).expect("a tcp port in the address");
                return port.parse::<u16>().unwrap();
            }
        }
    })
    .await
    .expect("the node reported no listen address");
    (node, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

/// One `multistream-select` message: the length of the line, then the line.
fn message(protocol: &str) -> Vec<u8> {
    let line = format!("{protocol}\n");
    let mut bytes = vec![u8::try_from(line.len()).expect("a short protocol id")];
    bytes.extend(line.as_bytes());
    bytes
}

/// What came of one proposal: the bytes the node wrote back, and whether the swarm showed a
/// connection or any event of a behaviour, which is what a running protocol handler produces.
struct Outcome {
    answer: Vec<u8>,
    handler_events: usize,
}

/// Opens a raw TCP connection to `target`, proposes `protocol` before any secure handshake and
/// drives `node` for [`LISTEN`], reading what the node answers.
async fn propose_on_bare_tcp(node: &mut NodeSwarm, target: SocketAddr, protocol: &str) -> Outcome {
    let stream = TcpStream::connect(target).await.unwrap();
    let opening = [MULTISTREAM_HEADER, &message(protocol)].concat();
    stream.writable().await.unwrap();
    // A few dozen bytes on a fresh loopback connection go out in one write.
    assert_eq!(stream.try_write(&opening).unwrap(), opening.len());
    let mut answer = Vec::new();
    let mut handler_events = 0;
    let mut buffer = [0_u8; 256];
    let _ = tokio::time::timeout(LISTEN, async {
        loop {
            tokio::select! {
                event = node.select_next_some() => {
                    if matches!(
                        event,
                        SwarmEvent::ConnectionEstablished { .. } | SwarmEvent::Behaviour(_)
                    ) {
                        handler_events += 1;
                    }
                }
                readable = stream.readable() => {
                    readable.unwrap();
                    match stream.try_read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => answer.extend_from_slice(&buffer[..count]),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                }
            }
        }
    })
    .await;
    Outcome {
        answer,
        handler_events,
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The proposal of `protocol` is not accepted: the node never echoes the id, which is how
/// `multistream-select` accepts, and runs no handler.
async fn assert_not_accepted(protocol: &str) {
    let (mut node, target) = start_node_swarm().await;

    let outcome = propose_on_bare_tcp(&mut node, target, protocol).await;

    assert!(
        !contains(&outcome.answer, protocol),
        "the node accepted {protocol} before the secure channel: {:?}",
        String::from_utf8_lossy(&outcome.answer)
    );
    // The node answers `na` today; a transport that closes the connection instead is as good.
    assert!(
        outcome.answer.is_empty() || contains(&outcome.answer, "na\n"),
        "the node neither refused with na nor closed: {:?}",
        String::from_utf8_lossy(&outcome.answer)
    );
    assert_eq!(
        outcome.handler_events, 0,
        "a protocol handler ran for {protocol}"
    );
}

#[tokio::test]
async fn the_mailbox_id_proposed_before_the_secure_handshake_is_not_accepted() {
    assert_not_accepted(mailbox_v1::PROTOCOL_NAME).await;
}

#[tokio::test]
async fn the_directory_id_proposed_before_the_secure_handshake_is_not_accepted() {
    assert_not_accepted(directory::PROTOCOL_NAME).await;
}

#[tokio::test]
async fn the_noise_id_is_not_accepted() {
    assert_not_accepted(NOISE_ID).await;
}

#[tokio::test]
async fn the_security_protocol_proposed_the_same_way_is_accepted_which_shows_the_test_can_fail() {
    let (mut node, target) = start_node_swarm().await;

    let outcome = propose_on_bare_tcp(&mut node, target, TLS_ID).await;

    assert!(
        contains(&outcome.answer, TLS_ID),
        "the node did not accept {TLS_ID}: {:?}",
        String::from_utf8_lossy(&outcome.answer)
    );
}
