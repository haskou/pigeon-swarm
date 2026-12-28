// SPDX-License-Identifier: AGPL-3.0-only
//! A node swarm that the test polls itself: what its gate refused while the test
//! drove it, its listen addresses, and QUIC clients whose handshakes it never
//! gets to finish.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr,
    futures::StreamExt as _,
    multiaddr::Protocol,
    request_response,
    swarm::{ListenError, SwarmEvent},
};
use pigeon_net::{answer::CountingSender, mailbox_v1::Answer};
use pigeon_node::{
    connection_gate::{ConnectionLedger, GateConfig, Refusal},
    node::{BehaviourEvent, NodeSwarm},
    node_proof::GateEvent,
};
use pigeon_proto::mailbox_v1::ErrorCode;
use tokio::{net::UdpSocket, task::JoinHandle};

use super::{
    WAIT,
    client_swarm::node_swarm,
    fixture::next_node_identity,
    quic_wire::{Datagram, PacketKind},
};

/// The connections that the gate of a driven node refused because the TCP slots, the QUIC
/// slots or the handshake share of a source were full.
#[derive(Default)]
pub struct Refused {
    pub tcp_slots: usize,
    pub quic_slots: usize,
    pub share: usize,
}

/// Polls `node` until `until`, answering every mailbox request with an error
/// response (a client of these tests only needs an answer) and counting the
/// connections the gate refused, by rule.
pub async fn drive(node: &mut NodeSwarm, until: Instant, refused: &mut Refused) {
    let mut sender = CountingSender::new();
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let Ok(event) = tokio::time::timeout(left, node.select_next_some()).await else {
            return;
        };
        match event {
            SwarmEvent::IncomingConnectionError {
                error: ListenError::Denied { cause },
                ..
            } => match cause.downcast_ref::<Refusal>() {
                Some(Refusal::PendingIncoming) => refused.tcp_slots += 1,
                Some(Refusal::PendingQuic) => refused.quic_slots += 1,
                Some(Refusal::PendingPerPrefix) => refused.share += 1,
                _ => {}
            },
            SwarmEvent::Behaviour(GateEvent::Inner(BehaviourEvent::MailboxV1(
                request_response::Event::Message {
                    message: request_response::Message::Request { channel, .. },
                    ..
                },
            ))) => {
                // The swarm under test is a bare one with no service behind it,
                // so this test answers for the service: a client that is connected
                // must get an answer while the pool is full. A test answer
                // has nothing to count, but the one send path of the type is
                // the counting sender.
                sender.send(
                    &mut node.behaviour_mut().inner_mut().mailbox_v1,
                    channel,
                    Answer::inline(ErrorCode::Invalid),
                );
            }
            _ => {}
        }
    }
}

/// Polls `node` for as long as `work` takes, and returns its result.
pub async fn with_node<T>(
    node: &mut NodeSwarm,
    refused: &mut Refused,
    work: impl Future<Output = T>,
) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! {
            output = &mut work => return output,
            () = drive(node, Instant::now() + Duration::from_millis(50), refused) => {}
        }
    }
}

/// Polls `node` until `reached` holds on the ledger of its gate.
pub async fn until_ledger(
    node: &mut NodeSwarm,
    refused: &mut Refused,
    within: Duration,
    reached: impl Fn(&ConnectionLedger) -> bool,
) {
    let deadline = Instant::now() + within;
    while !reached(ledger(node)) {
        assert!(
            Instant::now() < deadline,
            "{} TCP and {} QUIC handshakes pending",
            ledger(node).pending_incoming(),
            ledger(node).pending_quic()
        );
        drive(node, Instant::now() + Duration::from_millis(50), refused).await;
    }
}

/// What the gate of `node` counts.
pub fn ledger(node: &NodeSwarm) -> &ConnectionLedger {
    node.behaviour().inner().gate.ledger()
}

/// A swarm under `gate` that listens on a TCP and a QUIC port of `127.0.0.1`,
/// with its two addresses.
pub async fn node_on_tcp_and_quic(gate: GateConfig) -> (NodeSwarm, Multiaddr, Multiaddr) {
    let mut node = node_swarm(
        &next_node_identity(),
        Duration::from_secs(30),
        Duration::from_secs(60),
        gate,
        16,
    );
    for address in ["/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"] {
        node.listen_on(address.parse().unwrap()).unwrap();
    }
    let (tcp, quic) = listen_addresses(&mut node).await;
    (node, tcp, quic)
}

/// Waits for the node to report one TCP and one QUIC listen address.
async fn listen_addresses(node: &mut NodeSwarm) -> (Multiaddr, Multiaddr) {
    let (mut tcp, mut quic) = (None, None);
    tokio::time::timeout(WAIT, async {
        while tcp.is_none() || quic.is_none() {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                if address
                    .iter()
                    .any(|protocol| matches!(protocol, Protocol::Tcp(_)))
                {
                    tcp = Some(address);
                } else {
                    quic = Some(address);
                }
            }
        }
    })
    .await
    .expect("the node reported no listen addresses");
    (tcp.unwrap(), quic.unwrap())
}

/// The IPv4 socket address of `/ip4/<a>/tcp/<port>` or `/ip4/<a>/udp/<port>`,
/// whatever follows.
pub fn ipv4_socket_address(address: &Multiaddr) -> SocketAddr {
    let mut parts = address.iter();
    match (parts.next(), parts.next()) {
        (Some(Protocol::Ip4(ip)), Some(Protocol::Tcp(port) | Protocol::Udp(port))) => {
            SocketAddr::from((ip, port))
        }
        _ => panic!("no IPv4 address with a port: {address}"),
    }
}

/// A relay on `127.0.0.1` that forwards every datagram it gets to `node`, hands
/// the first Retry of the node back and drops every other answer (they come back
/// to the relay's own port). A client that dials the relay port shows the node
/// that its address is real, from a source of its own, and never sees the node's
/// handshake flight, so its handshake never completes. Returns the relay port.
pub async fn silent_relay(node: SocketAddr) -> (u16, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut datagram = vec![0_u8; 65_536];
        let mut client = None;
        let mut retried = false;
        while let Ok((length, from)) = socket.recv_from(&mut datagram).await {
            let bytes = &datagram[..length];
            if from != node {
                client = Some(from);
                let _ = socket.send_to(bytes, node).await;
            } else if let Some(client) = client
                && !retried
                && Datagram::read(bytes).kind == PacketKind::Retry
            {
                retried = true;
                let _ = socket.send_to(bytes, client).await;
            }
        }
    });
    (port, task)
}
