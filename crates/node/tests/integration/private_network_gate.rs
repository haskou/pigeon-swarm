// SPDX-License-Identifier: AGPL-3.0-only
//! The deny gate of a private network on real `libp2p` swarms over loopback:
//! what it denies reaches no later behaviour and is never dialled.
//!
//! The unit tests of `private_network` cover each form of address; these tests
//! cover what only a swarm shows: which callbacks run, and what is dialled.

use std::{
    convert::Infallible,
    io::ErrorKind,
    net::TcpListener,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    core::{Endpoint, transport::PortUse},
    futures::StreamExt as _,
    identify,
    identity::PublicKey,
    swarm::{
        ConnectionDenied, ConnectionId, DialError, FromSwarm, ListenError, NetworkBehaviour,
        SwarmEvent, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm, dial_opts::DialOpts,
        dummy,
    },
    tcp, tls, yamux,
};
use pigeon_net::{
    bulk::{BulkBehaviour, BulkEvent, BulkLimits},
    forwarding::protocol,
};
use pigeon_node::private_network::{
    AddressRefusal, Denial, DenyGate, PrivateBehaviour, PrivateBehaviourEvent,
};

use crate::common::{small_gate, test_keypair};

const WAIT: Duration = Duration::from_secs(20);
const TCP_LISTEN: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC_LISTEN: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

/// A later field that writes down every connection it is asked about, and adds
/// `extra` to each dial.
#[derive(Default)]
struct Recorder {
    seen: Vec<&'static str>,
    extra: Vec<Multiaddr>,
}

impl NetworkBehaviour for Recorder {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.seen.push("pending inbound");
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.seen.push("established inbound");
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.seen.push("pending outbound");
        Ok(self.extra.clone())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.seen.push("established outbound");
        Ok(dummy::ConnectionHandler)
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

/// The gate with a recorder behind it.
#[derive(NetworkBehaviour)]
struct Recorded {
    deny: DenyGate,
    recorder: Recorder,
}

/// A swarm that speaks TCP and QUIC, so that the gate, and not a missing
/// transport, is what refuses QUIC.
fn swarm_with<B: NetworkBehaviour>(behaviour: impl FnOnce(PublicKey) -> B) -> Swarm<B> {
    SwarmBuilder::with_existing_identity(test_keypair())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_quic()
        .with_behaviour(|key| behaviour(key.public()))
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

fn recorded(extra: Vec<Multiaddr>) -> Swarm<Recorded> {
    swarm_with(|_| Recorded {
        deny: DenyGate::new(),
        recorder: Recorder {
            seen: Vec::new(),
            extra,
        },
    })
}

async fn listen<B: NetworkBehaviour>(swarm: &mut Swarm<B>, address: &str) -> Multiaddr {
    swarm.listen_on(address.parse().unwrap()).unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            return address;
        }
    }
}

/// Dials `address` from a plain swarm and drives both until the server admits
/// the connection (`None`) or a behaviour denies it (the reason).
async fn incoming<B: NetworkBehaviour>(
    server: &mut Swarm<B>,
    address: &Multiaddr,
) -> Option<Denial> {
    let mut client = swarm_with(|_| dummy::Behaviour);
    client
        .dial(
            DialOpts::peer_id(*server.local_peer_id())
                .addresses(vec![address.clone()])
                .build(),
        )
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                event = server.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { .. } => return None,
                    SwarmEvent::IncomingConnectionError {
                        error: ListenError::Denied { cause }, ..
                    } => return Some(cause.downcast::<Denial>().unwrap()),
                    _ => {}
                },
                _ = client.select_next_some() => {}
            }
        }
    })
    .await
    .expect("the server decided in time")
}

#[tokio::test]
async fn a_quic_connection_is_denied_and_no_later_behaviour_sees_it() {
    let mut server = recorded(Vec::new());
    let quic = listen(&mut server, QUIC_LISTEN).await;
    let tcp = listen(&mut server, TCP_LISTEN).await;

    assert_eq!(
        incoming(&mut server, &quic).await,
        Some(Denial::Address(AddressRefusal::NotPlainTcp))
    );
    assert_eq!(server.behaviour().deny.denials(), 1);
    assert_eq!(server.behaviour().recorder.seen, [""; 0]);

    // The recorder does see what the gate lets pass.
    assert_eq!(incoming(&mut server, &tcp).await, None);
    assert_eq!(server.behaviour().deny.denials(), 1);
    assert_eq!(
        server.behaviour().recorder.seen,
        ["pending inbound", "established inbound"]
    );
}

/// The reason why the gate denied `dial`.
fn denied_dial(swarm: &mut Swarm<Recorded>, dial: DialOpts) -> Denial {
    match swarm.dial(dial) {
        Err(DialError::Denied { cause }) => cause.downcast::<Denial>().unwrap(),
        other => panic!("the dial was not denied: {other:?}"),
    }
}

#[tokio::test]
async fn a_dial_outside_the_rules_is_denied_and_no_later_behaviour_sees_it() {
    let mut dialer = recorded(vec!["/ip4/127.0.0.1/tcp/4001".parse().unwrap()]);
    let peer = test_keypair().public().to_peer_id();
    let tcp: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
    let quic: Multiaddr = "/ip4/127.0.0.1/udp/4001/quic-v1".parse().unwrap();

    let both = DialOpts::peer_id(peer)
        .addresses(vec![tcp.clone(), quic])
        .build();
    assert_eq!(
        denied_dial(&mut dialer, both),
        Denial::Address(AddressRefusal::NotPlainTcp)
    );
    let unnamed = DialOpts::unknown_peer_id().address(tcp).build();
    assert_eq!(denied_dial(&mut dialer, unnamed), Denial::NoExpectedPeer);
    // This form asks the behaviours for the addresses, and the recorder has one.
    assert_eq!(denied_dial(&mut dialer, peer.into()), Denial::NoAddress);

    assert_eq!(dialer.behaviour().deny.denials(), 3);
    assert_eq!(dialer.behaviour().recorder.seen, [""; 0]);
}

#[tokio::test]
async fn an_address_that_a_later_behaviour_adds_is_never_dialled() {
    let bait = TcpListener::bind("127.0.0.1:0").unwrap();
    bait.set_nonblocking(true).unwrap();
    let extra = format!("/ip4/127.0.0.1/tcp/{}", bait.local_addr().unwrap().port())
        .parse()
        .unwrap();
    let mut server = recorded(Vec::new());
    let address = listen(&mut server, TCP_LISTEN).await;
    let mut dialer = recorded(vec![extra]);
    dialer
        .dial(
            DialOpts::peer_id(*server.local_peer_id())
                .addresses(vec![address])
                .build(),
        )
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            tokio::select! {
                _ = server.select_next_some() => {}
                event = dialer.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionEstablished { .. }) {
                        return;
                    }
                }
            }
        }
    })
    .await
    .expect("the dial of the checked address succeeded in time");
    assert_eq!(
        dialer.behaviour().recorder.seen,
        ["pending outbound", "established outbound"]
    );
    assert_eq!(bait.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

fn private(key: PublicKey) -> PrivateBehaviour {
    let bulk = BulkLimits::for_node(16, 4).unwrap();
    PrivateBehaviour::new(key, small_gate(), bulk)
}

#[tokio::test]
async fn the_private_behaviour_denies_on_quic_a_peer_that_it_admits_on_tcp() {
    let mut server = swarm_with(private);
    let quic = listen(&mut server, QUIC_LISTEN).await;
    let tcp = listen(&mut server, TCP_LISTEN).await;

    let on_quic = incoming(&mut server, &quic).await;
    let on_tcp = incoming(&mut server, &tcp).await;

    assert_eq!(on_quic, Some(Denial::Address(AddressRefusal::NotPlainTcp)));
    assert_eq!(on_tcp, None);
}

#[tokio::test]
async fn the_private_behaviour_adds_no_address_that_a_peer_announced() {
    let mut server = swarm_with(private);
    let address = listen(&mut server, TCP_LISTEN).await;
    // `identify` tells no listen address, so the peer announces it as an external one.
    server.add_external_address(address.clone());
    let peer = *server.local_peer_id();
    let mut dialer = swarm_with(private);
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
                    if let SwarmEvent::Behaviour(PrivateBehaviourEvent::Identify(
                        identify::Event::Received { info, .. },
                    )) = event
                    {
                        return info.listen_addrs;
                    }
                }
            }
        }
    })
    .await
    .expect("the peer announced itself in time");
    assert_eq!(announced, std::slice::from_ref(&address));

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

/// Whether a peer that dials `address` gets a stream of the forwarding between members
/// to `server`: `false` when the gate denies its connection.
async fn gets_a_path_stream(server: &mut Swarm<PrivateBehaviour>, address: &Multiaddr) -> bool {
    let bulk = BulkLimits::for_node(16, 4).unwrap();
    let mut client = swarm_with(|_| BulkBehaviour::new(vec![protocol()], bulk));
    let peer = *server.local_peer_id();
    let dial = DialOpts::peer_id(peer).addresses(vec![address.clone()]);
    client.dial(dial.build()).unwrap();
    let decided = async {
        loop {
            tokio::select! {
                event = server.select_next_some() => match event {
                    SwarmEvent::Behaviour(PrivateBehaviourEvent::Bulk(BulkEvent::Inbound(_))) => {
                        return true;
                    }
                    SwarmEvent::IncomingConnectionError {
                        error: ListenError::Denied { .. }, ..
                    } => return false,
                    _ => {}
                },
                event = client.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { connection_id, .. } = event {
                        client.behaviour_mut().open_stream(peer, connection_id, protocol());
                    }
                }
            }
        }
    };
    tokio::time::timeout(WAIT, decided)
        .await
        .expect("the server decided in time")
}

/// The control of the gate for the forwarding between members: without the gate, or with
/// the streams in front of it, the first peer gets a stream like the second one.
#[tokio::test]
async fn a_peer_that_the_gate_denies_gets_no_stream_of_the_forwarding() {
    let mut server = swarm_with(private);
    let quic = listen(&mut server, QUIC_LISTEN).await;
    let tcp = listen(&mut server, TCP_LISTEN).await;

    assert!(!gets_a_path_stream(&mut server, &quic).await);
    assert!(gets_a_path_stream(&mut server, &tcp).await);
}
