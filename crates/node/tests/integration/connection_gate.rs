// SPDX-License-Identifier: AGPL-3.0-only
//! The connection gate on real `libp2p` swarms over loopback TCP: what it
//! refuses, and that closing a connection gives its slot back.
//!
//! The unit tests of `connection_gate::ledger` cover the counting rules; these
//! tests cover what only a swarm shows: that the callbacks fire in the order
//! the ledger assumes, that a refusal by the gate cleans the ledger, and that
//! a refused connection never reaches the application.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    convert::Infallible,
    io::Write as _,
    net::{SocketAddr, TcpStream},
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    core::{Endpoint, transport::PortUse},
    futures::StreamExt as _,
    identify,
    identity::Keypair,
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, ListenError, NetworkBehaviour, SwarmEvent,
        THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
        dial_opts::{DialOpts, PeerCondition},
        dummy,
    },
    tcp, tls, yamux,
};
use pigeon_node::{
    connection_gate::{ConnectionGate, GateConfig, GateLimits},
    node::{BehaviourEvent, NodeSwarm},
    node_proof::GateEvent,
};

use crate::common::{client_swarm::node_swarm, fixture::node_identity, small_gate};

const WAIT: Duration = Duration::from_secs(20);

fn limits() -> GateLimits {
    small_gate().limits
}

fn gate(limits: GateLimits) -> ConnectionGate {
    ConnectionGate::from_config(GateConfig {
        limits,
        ..small_gate()
    })
}

/// A swarm over TCP and TLS; `behaviour` decides what it does with
/// connections.
fn swarm_with<B: libp2p::swarm::NetworkBehaviour>(
    keypair: Keypair,
    behaviour: impl FnOnce() -> B,
) -> Swarm<B> {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| behaviour())
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

/// A server that only runs the gate, listening on loopback.
async fn gate_server(limits: GateLimits) -> (Swarm<ConnectionGate>, Multiaddr) {
    let mut server = swarm_with(crate::common::test_keypair(), || gate(limits));
    server
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
            break address;
        }
    };
    (server, addr)
}

fn client() -> Swarm<dummy::Behaviour> {
    swarm_with(crate::common::test_keypair(), || dummy::Behaviour)
}

/// What the server decided about one connection attempt.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Admitted(PeerId),
    Refused,
}

/// Dials `addr` from `client` and drives both swarms until the server has made
/// up its mind. Returns the verdict and the id of the server-side connection
/// when it was admitted.
async fn dial<S: NetworkBehaviour>(
    server: &mut Swarm<S>,
    client: &mut Swarm<dummy::Behaviour>,
    addr: &Multiaddr,
) -> Verdict {
    let server_peer = *server.local_peer_id();
    client
        .dial(
            DialOpts::peer_id(server_peer)
                .condition(PeerCondition::Always)
                .addresses(vec![addr.clone()])
                .build(),
        )
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                event = server.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        return Verdict::Admitted(peer_id);
                    }
                    SwarmEvent::IncomingConnectionError {
                        error: ListenError::Denied { .. }, ..
                    } => return Verdict::Refused,
                    _ => {}
                },
                _ = client.select_next_some() => {}
            }
        }
    })
    .await
    .expect("the server decided in time")
}

/// Drives both swarms until the server reports a closed connection.
async fn until_server_sees_a_close(
    server: &mut Swarm<ConnectionGate>,
    client: &mut Swarm<dummy::Behaviour>,
) {
    tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                event = server.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionClosed { .. }) {
                        return;
                    }
                }
                _ = client.select_next_some() => {}
            }
        }
    })
    .await
    .expect("the server saw the close in time");
}

#[tokio::test]
async fn connections_within_every_limit_are_admitted() {
    let (mut server, addr) = gate_server(limits()).await;
    let mut first = client();
    let verdict = dial(&mut server, &mut first, &addr).await;
    assert_eq!(verdict, Verdict::Admitted(*first.local_peer_id()));
    assert_eq!(server.behaviour().ledger().established_incoming(), 1);
    assert_eq!(server.behaviour().ledger().pending_incoming(), 0);
}

#[tokio::test]
async fn a_source_prefix_over_its_share_is_refused_and_a_close_gives_the_slot_back() {
    let (mut server, addr) = gate_server(GateLimits {
        max_incoming_per_prefix: 2,
        max_pending_per_prefix: 2,
        ..limits()
    })
    .await;
    // All loopback clients share one prefix.
    let (mut a, mut b, mut c) = (client(), client(), client());
    assert!(matches!(
        dial(&mut server, &mut a, &addr).await,
        Verdict::Admitted(_)
    ));
    assert!(matches!(
        dial(&mut server, &mut b, &addr).await,
        Verdict::Admitted(_)
    ));
    assert_eq!(dial(&mut server, &mut c, &addr).await, Verdict::Refused);
    assert_eq!(server.behaviour().ledger().established_incoming(), 2);
    assert_eq!(
        server.behaviour().ledger().pending_incoming(),
        0,
        "a refusal leaves nothing pending"
    );

    // `a` goes away: its slot is free for `c`.
    let a_peer = *a.local_peer_id();
    server.disconnect_peer_id(a_peer).unwrap();
    until_server_sees_a_close(&mut server, &mut a).await;
    assert!(matches!(
        dial(&mut server, &mut c, &addr).await,
        Verdict::Admitted(_)
    ));
    assert_eq!(server.behaviour().ledger().established_incoming(), 2);
}

#[tokio::test]
async fn a_peer_over_its_connection_count_is_refused_after_the_handshake() {
    let (mut server, addr) = gate_server(GateLimits {
        max_established_per_peer: 2,
        ..limits()
    })
    .await;
    let mut repeat = client();
    assert!(matches!(
        dial(&mut server, &mut repeat, &addr).await,
        Verdict::Admitted(_)
    ));
    assert!(matches!(
        dial(&mut server, &mut repeat, &addr).await,
        Verdict::Admitted(_)
    ));
    assert_eq!(
        dial(&mut server, &mut repeat, &addr).await,
        Verdict::Refused
    );
    // A different peer is not affected by `repeat`'s count.
    let mut other = client();
    assert!(matches!(
        dial(&mut server, &mut other, &addr).await,
        Verdict::Admitted(_)
    ));
    assert_eq!(server.behaviour().ledger().established_incoming(), 3);
}

#[tokio::test]
async fn the_total_of_established_incoming_connections_is_limited() {
    let (mut server, addr) = gate_server(GateLimits {
        max_established_incoming: 2,
        ..limits()
    })
    .await;
    let mut clients: Vec<_> = (0..3).map(|_| client()).collect();
    let mut verdicts = Vec::new();
    for client in &mut clients {
        verdicts.push(dial(&mut server, client, &addr).await);
    }
    assert!(matches!(verdicts[0], Verdict::Admitted(_)));
    assert!(matches!(verdicts[1], Verdict::Admitted(_)));
    assert_eq!(verdicts[2], Verdict::Refused);
    assert_eq!(server.behaviour().ledger().established_incoming(), 2);
}

#[tokio::test]
async fn a_limit_of_zero_pending_connections_refuses_every_incoming_connection() {
    let (mut server, addr) = gate_server(GateLimits {
        max_pending_incoming: 0,
        ..limits()
    })
    .await;
    let mut anyone = client();
    assert_eq!(
        dial(&mut server, &mut anyone, &addr).await,
        Verdict::Refused
    );
    assert!(server.behaviour().ledger().is_empty());
}

// --- A handshake that fails or never finishes must give its slot back -------

/// The loopback socket address of a listen address like `/ip4/127.0.0.1/tcp/N`.
fn socket_of(addr: &Multiaddr) -> SocketAddr {
    use libp2p::multiaddr::Protocol;
    let mut ip = None;
    let mut port = None;
    for part in addr {
        match part {
            Protocol::Ip4(v4) => ip = Some(v4),
            Protocol::Tcp(p) => port = Some(p),
            _ => {}
        }
    }
    SocketAddr::from((ip.unwrap(), port.unwrap()))
}

/// Drives the server until `condition` holds on its ledger, so that a raw
/// connection is known to have reached the gate.
async fn until_ledger(
    server: &mut Swarm<ConnectionGate>,
    condition: impl Fn(&Swarm<ConnectionGate>) -> bool,
) {
    tokio::time::timeout(WAIT, async {
        while !condition(server) {
            tokio::select! {
                _ = server.select_next_some() => {}
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    })
    .await
    .expect("the ledger reached the expected state in time");
}

/// Drives the server until a connection fails for a reason other than a
/// refusal by the gate (a failed or abandoned handshake).
async fn until_handshake_failure(server: &mut Swarm<ConnectionGate>) {
    tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::IncomingConnectionError { error, .. } =
                server.select_next_some().await
            {
                assert!(
                    !matches!(error, ListenError::Denied { .. }),
                    "expected a failed handshake, not a refusal: {error}"
                );
                return;
            }
        }
    })
    .await
    .expect("the handshake failure was reported in time");
}

/// A raw connection takes the only pending slot, is refused to others while it
/// is open, and gives the slot back when its handshake fails.
async fn abandoned_handshake_frees_the_slot(garbage: &[u8]) {
    let (mut server, addr) = gate_server(GateLimits {
        max_pending_incoming: 1,
        ..limits()
    })
    .await;
    let mut raw = TcpStream::connect(socket_of(&addr)).unwrap();
    until_ledger(&mut server, |s| {
        s.behaviour().ledger().pending_incoming() == 1
    })
    .await;

    // While the raw connection is in its handshake, a real peer is refused.
    let mut blocked = client();
    assert_eq!(
        dial(&mut server, &mut blocked, &addr).await,
        Verdict::Refused
    );

    raw.write_all(garbage).unwrap();
    drop(raw);
    until_handshake_failure(&mut server).await;
    assert!(
        server.behaviour().ledger().is_empty(),
        "a failed handshake left a slot behind"
    );

    let mut after = client();
    assert!(matches!(
        dial(&mut server, &mut after, &addr).await,
        Verdict::Admitted(_)
    ));
}

#[tokio::test]
async fn a_connection_closed_during_its_handshake_frees_its_pending_slot() {
    abandoned_handshake_frees_the_slot(&[]).await;
}

#[tokio::test]
async fn a_connection_that_sends_garbage_and_closes_frees_its_pending_slot() {
    abandoned_handshake_frees_the_slot(&[0xFF; 64]).await;
}

/// A behaviour that vetoes connections after the gate admitted them, to show
/// that the gate releases what a later behaviour refuses.
struct Veto {
    inbound: bool,
    outbound: bool,
}

impl NetworkBehaviour for Veto {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.inbound {
            Err(ConnectionDenied::new(std::io::Error::other("vetoed")))
        } else {
            Ok(dummy::ConnectionHandler)
        }
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.outbound {
            Err(ConnectionDenied::new(std::io::Error::other("vetoed")))
        } else {
            Ok(dummy::ConnectionHandler)
        }
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[derive(NetworkBehaviour)]
struct Gated {
    gate: ConnectionGate,
    veto: Veto,
}

fn gated(limits: GateLimits, veto: Veto) -> Swarm<Gated> {
    swarm_with(crate::common::test_keypair(), || Gated {
        gate: gate(limits),
        veto,
    })
}

#[tokio::test]
async fn a_connection_refused_by_a_later_behaviour_is_released_by_the_gate() {
    let mut server = gated(
        GateLimits {
            max_pending_incoming: 1,
            max_incoming_per_prefix: 1,
            ..limits()
        },
        Veto {
            inbound: true,
            outbound: false,
        },
    );
    server
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
            break address;
        }
    };
    // Each attempt is vetoed after the gate counted it. With one slot of each
    // kind, a leak would make the second attempt fail at the gate instead.
    for _ in 0..3 {
        let mut visitor = client();
        assert_eq!(
            dial(&mut server, &mut visitor, &addr).await,
            Verdict::Refused
        );
        let ledger = server.behaviour().gate.ledger();
        assert!(
            ledger.is_empty(),
            "a vetoed connection stayed in the ledger"
        );
    }
}

#[tokio::test]
async fn a_dial_refused_by_a_later_behaviour_is_released_by_the_gate() {
    let (mut target, addr) = gate_server(limits()).await;
    let mut dialer = gated(
        GateLimits {
            max_established_per_peer: 1,
            ..limits()
        },
        Veto {
            inbound: false,
            outbound: true,
        },
    );
    dialer
        .dial(
            DialOpts::peer_id(*target.local_peer_id())
                .addresses(vec![addr])
                .build(),
        )
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                _ = target.select_next_some() => {}
                event = dialer.select_next_some() => {
                    if matches!(event, SwarmEvent::OutgoingConnectionError { .. }) {
                        return;
                    }
                }
            }
        }
    })
    .await
    .expect("the dial failed in time");
    assert!(
        dialer.behaviour().gate.ledger().is_empty(),
        "a vetoed dial stayed in the ledger"
    );
}

/// The swarm of a node, with a valid proof of work: `identify` runs between two of them.
fn public_node(index: usize) -> NodeSwarm {
    node_swarm(&node_identity(index), WAIT, WAIT, small_gate(), 8)
}

/// The relay client dials a relay with every address that a behaviour adds, and the gate
/// sees only the addresses that the dial names. The connection is closed first: while one is
/// open, the request behaviours add the address at which this node dialed it.
#[tokio::test]
async fn the_public_behaviour_adds_no_address_that_a_peer_announced() {
    let mut server = public_node(0);
    server
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
            break address;
        }
    };
    let peer = *server.local_peer_id();
    let mut dialer = public_node(1);
    dialer
        .dial(
            DialOpts::peer_id(peer)
                .addresses(vec![address.clone()])
                .build(),
        )
        .unwrap();
    let announced = tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                _ = server.select_next_some() => {}
                event = dialer.select_next_some() => {
                    if let SwarmEvent::Behaviour(GateEvent::Inner(BehaviourEvent::Identify(
                        identify::Event::Received { info, .. },
                    ))) = event
                    {
                        return info.listen_addrs;
                    }
                }
            }
        }
    })
    .await
    .expect("the peer announced itself in time");
    assert!(announced.contains(&address), "{announced:?}");
    dialer.disconnect_peer_id(peer).unwrap();
    tokio::time::timeout(WAIT, async {
        while !matches!(
            dialer.select_next_some().await,
            SwarmEvent::ConnectionClosed { .. }
        ) {}
    })
    .await
    .expect("the connection closed in time");

    let added = dialer
        .behaviour_mut()
        .handle_pending_outbound_connection(
            ConnectionId::new_unchecked(usize::MAX),
            Some(peer),
            &[address],
            Endpoint::Dialer,
        )
        .unwrap();
    assert_eq!(added, Vec::<Multiaddr>::new());
}
