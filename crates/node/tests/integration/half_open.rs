// SPDX-License-Identifier: AGPL-3.0-only
//! Pins the numbers of the signed residual of spec 4.5, "Residual, half-open
//! and established connections": how many sources it takes to fill the
//! handshake pool and the established slots, how long a silent connection holds
//! a handshake slot, what holds an established slot, and what an IPv6 listener
//! adds. Each test fails when its number changes, so the row cannot go stale
//! silently (a library bump that moves the handshake timeout, a default that
//! moves, a prefix cut that folds 6to4).
//!
//! The node is the real one: the swarm of `node_swarm` (T1) or the `Node` of
//! the start path (T2), with the defaults of `Config`. Every source address is
//! a different `127.0.0.x` of the Docker Linux loopback, which is one `/32` each.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::HashSet,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId, SwarmBuilder, Transport,
    core::{
        transport::{DialOpts, ListenerId, TransportError, TransportEvent},
        upgrade,
    },
    futures::{FutureExt as _, StreamExt as _, future::BoxFuture},
    identity::Keypair,
    multiaddr::Protocol,
    noise, request_response,
    swarm::{ConnectionId, ListenError, NetworkBehaviour, Swarm, SwarmEvent},
    tcp, yamux,
};
use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};
use pigeon_net::answer::CountingSender;
use pigeon_net::mailbox_v1::{Answer, protocol as mailbox_v1_protocol};
use pigeon_node::{
    config::Config,
    connection_gate::{ConnectionLedger, PrefixLengths, Refusal, SourcePrefix},
    node::{BehaviourEvent, Node, NodeEvent, NodeSwarm},
    node_proof::{GateEvent, NodeProofGate},
};
use pigeon_proto::mailbox_v1::{ErrorCode, Response};
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::{mpsc, oneshot},
};

use crate::common::{
    TestClient, WAIT,
    client_swarm::node_swarm,
    fixture::{NodeIdentity, next_node_identity},
    probe_request,
    proof_peer::{FAST_252, FastKey},
    stall::StallCodec,
};

/// The loopback address `127.0.0.<host>`: a source prefix of its own.
fn source(host: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, host)
}

/// The defaults of the node (`Config` without flags), as the gate takes them.
fn default_config() -> Config {
    Config::try_parse_from(["pigeon-node"]).unwrap()
}

fn tcp_port_of(address: &Multiaddr) -> u16 {
    address
        .iter()
        .find_map(|part| match part {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("a TCP address")
}

// ---------------------------------------------------------------- T3 (pure)

/// A multiaddress of the IP address `address`, a port and nothing else.
fn tcp_address(address: IpAddr, port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::from(address))
        .with(Protocol::Tcp(port))
}

/// The IPv6 address of host `host` in the `/56` number `slash_56` of the `/48`
/// `2001:db8:1::/48`.
fn in_slash_48(slash_56: u8, host: u16) -> Ipv6Addr {
    Ipv6Addr::new(
        0x2001,
        0x0db8,
        0x0001,
        u16::from(slash_56) << 8,
        0,
        0,
        0,
        host,
    )
}

/// An address in the `/56` number `slash_56` of the `/48` number `site` of the `/32`
/// number `allocation`: native IPv6, outside every translation prefix.
fn in_site(allocation: u16, site: u16, slash_56: u8) -> Ipv6Addr {
    Ipv6Addr::new(
        0x2001,
        0x0db8 + allocation,
        site,
        u16::from(slash_56) << 8,
        0,
        0,
        0,
        1,
    )
}

#[test]
fn one_ipv6_slash_48_is_256_source_prefixes_and_6to4_folds_to_its_ipv4_address() {
    let lengths = PrefixLengths::new(32, 56).unwrap();
    // 256 addresses that differ in bits 48 to 56 are 256 source prefixes.
    let prefixes: HashSet<SourcePrefix> = (0..=255_u8)
        .map(|slash_56| lengths.of_ip(IpAddr::V6(in_slash_48(slash_56, 1))))
        .collect();
    assert_eq!(prefixes.len(), 256);
    // Two hosts of one /56 are one prefix.
    assert_eq!(
        lengths.of_ip(IpAddr::V6(in_slash_48(7, 1))),
        lengths.of_ip(IpAddr::V6(in_slash_48(7, 2)))
    );
    // 6to4: the holder of the IPv4 address 192.0.2.1 owns 2002:c000:0201::/48. The
    // IPv4-mapped form and every address of that /48 are folded into its IPv4
    // address, so the holder gets one source prefix, not 256.
    let held = Ipv4Addr::new(192, 0, 2, 1);
    let six_to_four = Ipv6Addr::new(0x2002, 0xc000, 0x0201, 0, 0, 0, 0, 1);
    assert_eq!(
        lengths.of_ip(IpAddr::V6(six_to_four)),
        lengths.of_ip(IpAddr::V4(held))
    );
    assert_eq!(
        lengths.of_ip(IpAddr::V6(held.to_ipv6_mapped())),
        lengths.of_ip(IpAddr::V4(held))
    );
    let inside_the_holder_48: HashSet<SourcePrefix> = (0..=255_u16)
        .map(|slash_56| {
            let address = Ipv6Addr::new(0x2002, 0xc000, 0x0201, slash_56 << 8, 0, 0, 0, 1);
            lengths.of_ip(IpAddr::V6(address))
        })
        .collect();
    assert_eq!(
        inside_the_holder_48,
        HashSet::from([lengths.of_ip(IpAddr::V4(held))])
    );
}

/// A ledger of the default limits.
fn default_ledger() -> ConnectionLedger {
    ConnectionLedger::new(default_config().gate_limits().unwrap(), HashSet::new())
}

/// A ledger of the default limits whose `--peer` list holds `peers` nodes, so that
/// the strangers have the established slots less the reserve.
fn default_ledger_with_peers(peers: usize) -> ConnectionLedger {
    let configured = (0..peers).map(|_| PeerId::random()).collect();
    ConnectionLedger::new(default_config().gate_limits().unwrap(), configured)
}

/// Admits a handshake of a fresh connection id from `address`.
fn admit_from(
    ledger: &mut ConnectionLedger,
    id: &mut usize,
    address: Ipv6Addr,
) -> Result<ConnectionId, Refusal> {
    *id += 1;
    let connection = ConnectionId::new_unchecked(*id);
    let remote = tcp_address(IpAddr::V6(address), 4001);
    ledger
        .admit_pending(connection, &remote)
        .map(|()| connection)
}

#[test]
fn sixteen_ipv6_48s_in_four_32s_fill_the_handshake_pool_and_seven_in_two_32s_hold_the_stranger_slots_of_a_default_ledger()
 {
    // The handshake pool: 16 /48s in 4 /32s hold 8 each (the /48 handshake cap),
    // 32 per /32 (the /32 cap), and the 129th handshake is refused for the pool.
    // Each connection is in a /56 of its own, so only the /48 and /32 caps bind.
    let mut ledger = default_ledger();
    let mut id = 0_usize;
    for allocation in 0..4 {
        for site in 0..4 {
            for slash_56 in 0..8 {
                admit_from(&mut ledger, &mut id, in_site(allocation, site, slash_56)).unwrap();
            }
        }
    }
    assert_eq!(ledger.pending_incoming(), 128);
    assert_eq!(
        admit_from(&mut ledger, &mut id, in_site(4, 0, 0)),
        Err(Refusal::PendingIncoming)
    );
    // The same 16 /48s in one /32 stop at the /32 cap of 32.
    let mut ledger = default_ledger();
    for site in 0..4 {
        for slash_56 in 0..8 {
            admit_from(&mut ledger, &mut id, in_site(0, site, slash_56)).unwrap();
        }
    }
    assert_eq!(
        admit_from(&mut ledger, &mut id, in_site(0, 4, 0)),
        Err(Refusal::PendingPerAllocation)
    );

    // The established slots left for strangers, 118 less the reserve of 15: 7 /48s
    // in 2 /32s hold 16 each (the /48 cap) and 64 per /32 (the /32 cap). The 104th
    // connection is refused for the total.
    let mut ledger = default_ledger_with_peers(15);
    for (n, (allocation, site)) in (0..2)
        .flat_map(|allocation| (0..4).map(move |site| (allocation, site)))
        .take(7)
        .enumerate()
    {
        let count = if n == 6 { 7 } else { 16 };
        for slash_56 in 0..count {
            let connection =
                admit_from(&mut ledger, &mut id, in_site(allocation, site, slash_56)).unwrap();
            // A fresh peer id each time: the per-peer share of 4 does not bind.
            ledger
                .admit_established_inbound(connection, PeerId::random())
                .unwrap();
        }
    }
    assert_eq!(ledger.established_incoming(), 103);
    let connection = admit_from(&mut ledger, &mut id, in_site(2, 0, 0)).unwrap();
    assert_eq!(
        ledger.admit_established_inbound(connection, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    // One /48 holds 16 and one /32 holds 64, however many other /48s are free.
    assert_eq!(
        admit_from(&mut ledger, &mut id, in_site(0, 0, 200)),
        Err(Refusal::PerSite)
    );
    assert_eq!(
        admit_from(&mut ledger, &mut id, in_site(0, 4, 0)),
        Err(Refusal::PerAllocation)
    );
}

#[test]
fn the_default_listen_address_has_no_ipv6_component() {
    // The IPv6 case of the row needs an owner who adds an `/ip6` address by hand.
    let config = default_config();
    assert_eq!(config.listen.len(), 1, "one default address");
    for address in &config.listen {
        assert!(
            address.iter().all(|part| !matches!(part, Protocol::Ip6(_))),
            "{address}"
        );
    }
}

// ----------------------------------------------------------------------- T1

/// What the node under test saw while the test drove it.
#[derive(Default)]
struct Refused {
    pending_pool: usize,
    pending_share: usize,
}

/// Polls `node` until `until`, answering every mailbox request with an error
/// response (the client of T1 only needs an answer) and counting the
/// connections the gate refused, by rule.
async fn drive(node: &mut NodeSwarm, until: Instant, refused: &mut Refused) {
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
                Some(Refusal::PendingIncoming) => refused.pending_pool += 1,
                Some(Refusal::PendingPerPrefix) => refused.pending_share += 1,
                _ => {}
            },
            SwarmEvent::Behaviour(GateEvent::Inner(BehaviourEvent::MailboxV1(
                request_response::Event::Message {
                    message: request_response::Message::Request { channel, .. },
                    ..
                },
            ))) => {
                // The swarm under test is a bare one with no service behind it,
                // so this test answers for the service: the early client of the
                // test must get an answer while the pool is full. A test answer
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
async fn with_node<T>(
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

/// A TCP connection from `127.0.0.<host>` to `node` that sends nothing.
async fn silent_connection(host: u8, node: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket
        .bind(SocketAddr::new(source(host).into(), 0))
        .unwrap();
    socket.connect(node).await.unwrap()
}

/// Opens `count` silent connections from `127.0.0.<host>` while polling `node`.
async fn open_silent(
    host: u8,
    count: usize,
    target: SocketAddr,
    node: &mut NodeSwarm,
    refused: &mut Refused,
) -> Vec<TcpStream> {
    let mut streams = Vec::new();
    for _ in 0..count {
        let connecting = silent_connection(host, target);
        tokio::pin!(connecting);
        let stream = loop {
            tokio::select! {
                stream = &mut connecting => break stream,
                () = drive(node, Instant::now() + Duration::from_millis(20), refused) => {}
            }
        };
        streams.push(stream);
    }
    streams
}

/// How long a connection may stay open before the test says the node did not
/// close it "at once": half the handshake timeout of the defaults. A node that
/// admitted the connection holds it for the whole timeout, so the two cases stay
/// half a timeout apart however late a loaded host polls the node.
fn closed_at_once_within() -> Duration {
    default_config().gate_limits().unwrap().handshake_timeout / 2
}

/// Whether `node` closes a connection from `127.0.0.<host>` at once: it does when
/// the gate refused it, and it keeps waiting for a handshake otherwise.
async fn node_closes_at_once(
    host: u8,
    target: SocketAddr,
    node: &mut NodeSwarm,
    refused: &mut Refused,
) -> bool {
    let stream = silent_connection(host, target).await;
    let closed = with_node(
        node,
        refused,
        tokio::time::timeout(closed_at_once_within(), stream.readable()),
    )
    .await
    .is_ok();
    closed && matches!(stream.try_read(&mut [0_u8; 1]), Ok(0) | Err(_))
}

async fn wait_for_pending(
    node: &mut NodeSwarm,
    refused: &mut Refused,
    pending: usize,
    within: Duration,
) {
    let deadline = Instant::now() + within;
    while node.behaviour().inner().gate.ledger().pending_incoming() != pending {
        assert!(
            Instant::now() < deadline,
            "{} handshakes pending, not {pending}",
            node.behaviour().inner().gate.ledger().pending_incoming()
        );
        drive(node, Instant::now() + Duration::from_millis(50), refused).await;
    }
}

/// Starts the swarm of `node_swarm` with the defaults of `Config` and a
/// listener on every interface; returns it with its TCP address on loopback.
async fn start_node_swarm() -> (NodeSwarm, SocketAddr, Multiaddr) {
    let config = default_config();
    let mut node = node_swarm(
        &next_node_identity(),
        config.request_timeout(),
        config.idle_connection_timeout(),
        config.gate_config().unwrap(),
        config.streams_per_connection_cap(),
    );
    node.listen_on("/ip4/0.0.0.0/tcp/0".parse().unwrap())
        .unwrap();
    let port = tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                return tcp_port_of(&address);
            }
        }
    })
    .await
    .expect("the node reported no listen address");
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let address: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", node.local_peer_id())
        .parse()
        .unwrap();
    (node, target, address)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_addresses_of_eight_silent_tcp_connections_fill_the_handshake_pool_for_five_seconds()
 {
    let (mut node, target, address) = start_node_swarm().await;
    let mut refused = Refused::default();

    // A client connected before the flood.
    let mut early = TestClient::new();
    let peer = with_node(&mut node, &mut refused, early.connect(&address)).await;
    // The client sees its connection established before the node does. Until the
    // node has released the handshake slot of that connection, 127.0.0.1 holds one
    // slot of its share of 8 that no silent connection of the test holds: the 8th
    // silent connection is refused, and the 9th is admitted once that slot is
    // released.
    wait_for_pending(&mut node, &mut refused, 0, WAIT).await;

    // The pending share of one source prefix is 8: the 9th silent connection
    // from 127.0.0.1 is refused for the share, before the pool is full (the pool
    // is checked first, and it is not).
    let from_one_address = open_silent(1, 8, target, &mut node, &mut refused).await;
    wait_for_pending(&mut node, &mut refused, 8, WAIT).await;
    assert!(node_closes_at_once(1, target, &mut node, &mut refused).await);
    assert_eq!(refused.pending_share, 1, "the 9th handshake of 127.0.0.1");
    assert_eq!(refused.pending_pool, 0);
    drop(from_one_address);
    wait_for_pending(&mut node, &mut refused, 0, Duration::from_secs(5)).await;

    // Eight addresses at the share hold 64 handshakes: a ninth address still
    // completes a handshake, because the pool of 128 has room.
    let flood_started = Instant::now();
    let mut held = Vec::new();
    for host in 2..=9 {
        held.extend(open_silent(host, 8, target, &mut node, &mut refused).await);
    }
    wait_for_pending(&mut node, &mut refused, 64, Duration::from_secs(5)).await;
    let mut ninth = TestClient::new();
    let connected = with_node(&mut node, &mut refused, ninth.try_connect(&address)).await;
    assert!(connected, "a ninth address was refused with 64 slots free");
    // Its slot is released at the node before the pool is filled (see the early
    // client above): a slot still held would refuse the last of the flood.
    wait_for_pending(&mut node, &mut refused, 64, WAIT).await;

    // Sixteen addresses hold 8 silent connections each: the pool of 128 is full.
    for host in 10..=17 {
        held.extend(open_silent(host, 8, target, &mut node, &mut refused).await);
    }
    let flood_complete = Instant::now();
    wait_for_pending(&mut node, &mut refused, 128, Duration::from_secs(5)).await;
    assert_eq!(
        node.behaviour().inner().gate.ledger().pending_incoming(),
        128
    );

    // A seventeenth address is refused for the pool, over TCP and over libp2p.
    let before = refused.pending_pool;
    assert!(node_closes_at_once(18, target, &mut node, &mut refused).await);
    assert!(refused.pending_pool > before);
    let mut stranger = TestClient::new();
    let connected = with_node(&mut node, &mut refused, stranger.try_connect(&address)).await;
    assert!(!connected, "a stranger connected while the pool was full");

    // The client that was connected before the flood is served during it.
    let answer = with_node(
        &mut node,
        &mut refused,
        early.request_v1(peer, probe_request()),
    )
    .await;
    // The test node answers every request INVALID: an answer is all that counts.
    assert!(
        matches!(answer, Ok(Response::Error(ErrorCode::Invalid))),
        "the early client got no answer during the flood"
    );

    // The slots are held for the handshake timeout, 5 s by default: the first
    // silent connection opened at the start of the flood, so the pool is still
    // full at 3 s; the last opened when the flood completed, so it is free 2 s
    // after the last hold ends.
    drive(
        &mut node,
        flood_started + Duration::from_secs(3),
        &mut refused,
    )
    .await;
    assert_eq!(
        node.behaviour().inner().gate.ledger().pending_incoming(),
        128,
        "at 3 s"
    );
    drive(
        &mut node,
        flood_complete + Duration::from_secs(7),
        &mut refused,
    )
    .await;
    assert_eq!(
        node.behaviour().inner().gate.ledger().pending_incoming(),
        0,
        "2 s after the last hold of 5 s"
    );

    // And the node takes a new connection again.
    let mut again = TestClient::new();
    let connected = with_node(&mut node, &mut refused, again.try_connect(&address)).await;
    assert!(connected, "the node refused a connection with free slots");
    drop(held);
}

// ----------------------------------------------------------------------- T2

/// A TCP transport that dials from the source address `source` and listens as
/// usual. `libp2p-tcp` offers no way to choose the address of a dial (its port
/// reuse binds the unspecified address, so the kernel picks `127.0.0.1`), and
/// the node counts its limits per source address.
struct FromSource {
    listener: tcp::tokio::Transport,
    source: Ipv4Addr,
}

impl Transport for FromSource {
    type Output = tcp::tokio::TcpStream;
    type Error = io::Error;
    type ListenerUpgrade = <tcp::tokio::Transport as Transport>::ListenerUpgrade;
    type Dial = BoxFuture<'static, io::Result<tcp::tokio::TcpStream>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        address: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.listener.listen_on(id, address)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.listener.remove_listener(id)
    }

    fn dial(
        &mut self,
        address: Multiaddr,
        _: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        let target = socket_address_of(&address)
            .ok_or_else(|| TransportError::MultiaddrNotSupported(address.clone()))?;
        let source = self.source;
        Ok(async move {
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::new(source.into(), 0))?;
            Ok(tcp::tokio::TcpStream(socket.connect(target).await?))
        }
        .boxed())
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.get_mut().listener).poll(cx)
    }
}

/// The IPv4 socket address of `/ip4/<a>/tcp/<port>` with an optional `/p2p/..`.
fn socket_address_of(address: &Multiaddr) -> Option<SocketAddr> {
    let mut parts = address.iter();
    let (Some(Protocol::Ip4(ip)), Some(Protocol::Tcp(port))) = (parts.next(), parts.next()) else {
        return None;
    };
    Some(SocketAddr::new(ip.into(), port))
}

/// What a probe swarm saw on its connections.
#[derive(Debug)]
enum Seen {
    Listening(Multiaddr),
    Established {
        connection: ConnectionId,
        dialer: bool,
    },
    Closed {
        connection: ConnectionId,
        cause: String,
    },
    DialFailed,
    /// The probe opened one of its never-finished streams (`Stalls`).
    Stalled,
}

/// A command for a probe swarm.
enum Command {
    Dial(Multiaddr),
    Disconnect(PeerId),
}

/// What keeps the connections of a probe open: every `every`, one stream that
/// is opened and never finished (`common::stall`), on a connection to `node`.
/// The node ends it at its request timeout and the connection idles until the
/// next one. No request is ever read, so no request token is spent.
#[derive(Clone, Copy)]
struct Stalls {
    node: PeerId,
    every: Duration,
}

/// A swarm that dials from `source`, reports what it sees as `(tag, Seen)` on
/// `sink` and takes commands. It listens on `listen` when it is given an address,
/// and opens the streams of `stalls` when it is given them. It never closes a
/// connection by itself.
fn spawn_probe(
    tag: usize,
    keypair: Keypair,
    source: Ipv4Addr,
    listen: Option<Ipv4Addr>,
    stalls: Option<Stalls>,
    sink: mpsc::UnboundedSender<(usize, Seen)>,
) -> (mpsc::UnboundedSender<Command>, tokio::task::JoinHandle<()>) {
    let swarm = probe_swarm(keypair, source, stall_behaviour());
    run_probe(swarm, tag, listen, stalls, sink)
}

/// Like [`spawn_probe`] for a node of the network: the probe holds the fast key
/// `key` and answers the proof exchange with its floor proof, so a node that
/// dials it keeps the connection.
fn spawn_node_probe(
    tag: usize,
    key: &FastKey,
    source: Ipv4Addr,
    listen: Option<Ipv4Addr>,
    stalls: Option<Stalls>,
    sink: mpsc::UnboundedSender<(usize, Seen)>,
) -> (mpsc::UnboundedSender<Command>, tokio::task::JoinHandle<()>) {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    let own = verify_node_proof(&key.public, &key.floor_proof(), PowDifficulty::FLOOR).unwrap();
    let behaviour = NodeProofGate::new(stall_behaviour(), config.node_proof_policy().unwrap(), own);
    let swarm = probe_swarm(key.keypair(), source, behaviour);
    run_probe(swarm, tag, listen, stalls, sink)
}

type StallBehaviour = request_response::Behaviour<StallCodec>;

fn stall_behaviour() -> StallBehaviour {
    request_response::Behaviour::<StallCodec>::new(
        [(
            mailbox_v1_protocol(),
            request_response::ProtocolSupport::Outbound,
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(300))
            .with_max_concurrent_streams(99),
    )
}

/// A behaviour of a probe, plain or behind the proof exchange, that can open
/// its never-finished stream.
trait Probe: NetworkBehaviour + Send {
    fn stall(&mut self, node: &PeerId);
}

impl Probe for StallBehaviour {
    fn stall(&mut self, node: &PeerId) {
        self.send_request(node, ());
    }
}

impl Probe for NodeProofGate<StallBehaviour> {
    fn stall(&mut self, node: &PeerId) {
        self.inner_mut().send_request(node, ());
    }
}

fn probe_swarm<B: Probe + 'static>(keypair: Keypair, source: Ipv4Addr, behaviour: B) -> Swarm<B> {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_other_transport(|key| {
            let transport = FromSource {
                listener: tcp::tokio::Transport::new(tcp::Config::default()),
                source,
            };
            Ok(transport
                .upgrade(upgrade::Version::V1)
                .authenticate(noise::Config::new(key)?)
                .multiplex(yamux::Config::default()))
        })
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(3600)))
        .build()
}

fn run_probe<B: Probe + 'static>(
    mut swarm: Swarm<B>,
    tag: usize,
    listen: Option<Ipv4Addr>,
    stalls: Option<Stalls>,
    sink: mpsc::UnboundedSender<(usize, Seen)>,
) -> (mpsc::UnboundedSender<Command>, tokio::task::JoinHandle<()>) {
    if let Some(address) = listen {
        swarm
            .listen_on(format!("/ip4/{address}/tcp/0").parse().unwrap())
            .unwrap();
    }
    let (commands, mut received) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut stall_timer = stalls.map(|stalls| tokio::time::interval(stalls.every));
        loop {
            tokio::select! {
                Some(command) = received.recv() => match command {
                    Command::Dial(address) => {
                        if swarm.dial(address).is_err() {
                            let _ = sink.send((tag, Seen::DialFailed));
                        }
                    }
                    Command::Disconnect(peer) => {
                        let _ = swarm.disconnect_peer_id(peer);
                    }
                },
                Some(()) = async {
                    match stall_timer.as_mut() {
                        Some(timer) => {
                            timer.tick().await;
                            Some(())
                        }
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(stalls) = stalls
                        && swarm.is_connected(&stalls.node)
                    {
                        swarm.behaviour_mut().stall(&stalls.node);
                        let _ = sink.send((tag, Seen::Stalled));
                    }
                },
                event = swarm.select_next_some() => {
                    let seen = match event {
                        SwarmEvent::NewListenAddr { address, .. } => Seen::Listening(address),
                        SwarmEvent::ConnectionEstablished { connection_id, endpoint, .. } => {
                            Seen::Established {
                                connection: connection_id,
                                dialer: endpoint.is_dialer(),
                            }
                        }
                        SwarmEvent::ConnectionClosed { connection_id, cause, .. } => Seen::Closed {
                            connection: connection_id,
                            cause: format!("{cause:?}"),
                        },
                        SwarmEvent::OutgoingConnectionError { .. } => Seen::DialFailed,
                        _ => continue,
                    };
                    let _ = sink.send((tag, seen));
                }
            }
        }
    });
    (commands, task)
}

/// The node of the start path under test, with what it reported.
struct RunningNode {
    address: Multiaddr,
    peer: PeerId,
    events: mpsc::UnboundedReceiver<NodeEvent>,
    /// Peers the node reports as connected right now.
    connected: HashSet<PeerId>,
    _stop: oneshot::Sender<()>,
}

impl RunningNode {
    /// Starts a node with `flags` on every interface and waits for its address.
    async fn start(flags: &[String], identity: &NodeIdentity) -> Self {
        let mut args = vec!["pigeon-node".to_owned()];
        args.extend(flags.iter().cloned());
        args.extend(["--listen".to_owned(), "/ip4/0.0.0.0/tcp/0".to_owned()]);
        let config = Config::try_parse_from(args).unwrap();
        config.validate().unwrap();
        let node = Node::with_identity(&config, &identity.keypair, &identity.own).unwrap();
        let peer = node.local_peer_id();
        let (stop, stopped) = oneshot::channel::<()>();
        let (sender, mut events) = mpsc::unbounded_channel();
        tokio::spawn(node.run(
            async move {
                let _ = stopped.await;
            },
            sender,
        ));
        // The events that come before the listen address are the node's too. The
        // first dial of the start path can establish its connection before the
        // swarm reports the listen address (the swarm polls its connections before
        // its listeners), and a connected event that nobody applies is never sent
        // again: the node does not redial a peer it holds.
        let mut before_listening = Vec::new();
        let port = tokio::time::timeout(WAIT, async {
            loop {
                match events.recv().await.unwrap() {
                    NodeEvent::Listening(address) => return tcp_port_of(&address),
                    other => before_listening.push(other),
                }
            }
        })
        .await
        .expect("the node reported no listen address");
        let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}")
            .parse()
            .unwrap();
        let mut running = Self {
            address,
            peer,
            events,
            connected: HashSet::new(),
            _stop: stop,
        };
        for event in &before_listening {
            running.apply(event);
        }
        running
    }

    /// Applies one event of the node to `connected`.
    fn apply(&mut self, event: &NodeEvent) {
        match event {
            NodeEvent::PeerConnected(peer) => {
                self.connected.insert(*peer);
            }
            NodeEvent::PeerDisconnected(peer) => {
                self.connected.remove(peer);
            }
            NodeEvent::Listening(_)
            | NodeEvent::StoppedListening(_)
            | NodeEvent::AuthenticatedPeers(_) => {}
        }
    }

    /// Applies what the node reported so far to `connected`.
    fn catch_up(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            self.apply(&event);
        }
    }

    /// Waits until the node reports that `peer` disconnected, reading the events
    /// in order. [`Self::until`] sees only the state, and a node that redials
    /// every second can have disconnected and connected again between two of its
    /// polls: the disconnect is then never seen. Call it right after the command
    /// that causes the disconnect, with no `catch_up` in between: an earlier
    /// disconnect of `peer` that is still queued would end the wait at once.
    async fn until_disconnected(&mut self, what: &str, within: Duration, peer: PeerId) {
        let seen = tokio::time::timeout(within, async {
            loop {
                let event = self.events.recv().await.expect("the node stopped");
                let lost = matches!(&event, NodeEvent::PeerDisconnected(gone) if *gone == peer);
                self.apply(&event);
                if lost {
                    return;
                }
            }
        })
        .await;
        assert!(seen.is_ok(), "{what}: {} peers", self.connected.len());
    }

    /// Waits until the node has reported every peer of `peers` connected, reading
    /// the events in order: a peer that connects and is closed again by the node
    /// (an idle timeout) between two polls of [`Self::until`] would never be seen.
    async fn until_connected(&mut self, what: &str, within: Duration, peers: &[PeerId]) {
        let mut missing: HashSet<PeerId> = peers.iter().copied().collect();
        let seen = tokio::time::timeout(within, async {
            while !missing.is_empty() {
                let event = self.events.recv().await.expect("the node stopped");
                if let NodeEvent::PeerConnected(peer) = &event {
                    missing.remove(peer);
                }
                self.apply(&event);
            }
        })
        .await;
        assert!(seen.is_ok(), "{what}: {} peers missing", missing.len());
    }

    /// Waits until `condition` holds of the peers the node reports as connected.
    async fn until(
        &mut self,
        what: &str,
        within: Duration,
        condition: impl Fn(&HashSet<PeerId>) -> bool,
    ) {
        let deadline = Instant::now() + within;
        loop {
            self.catch_up();
            if condition(&self.connected) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: {} peers",
                self.connected.len()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Waits for the next `Listening` event of probe `tag` and returns its address;
/// every other event goes to `stash`.
async fn listening_address(
    sink: &mut mpsc::UnboundedReceiver<(usize, Seen)>,
    tag: usize,
    stash: &mut Vec<(usize, Seen)>,
) -> Multiaddr {
    tokio::time::timeout(WAIT, async {
        loop {
            let (from, seen) = sink.recv().await.unwrap();
            match seen {
                Seen::Listening(address) if from == tag => return address,
                other => stash.push((from, other)),
            }
        }
    })
    .await
    .expect("the probe never listened")
}

/// How long after its connection a client may take to show that the node closed
/// it, on loopback: a margin, not a measurement.
const CLOSE_WATCH: Duration = Duration::from_secs(5);

/// Starts a probe at `from`, dials `target` and returns what it saw within
/// [`CLOSE_WATCH`]: whether the connection was established and whether it was
/// closed.
async fn dial_and_watch(keypair: Keypair, from: Ipv4Addr, target: &Multiaddr) -> (bool, bool) {
    let (sink, mut seen) = mpsc::unbounded_channel();
    let (commands, task) = spawn_probe(1_000, keypair, from, None, None, sink);
    commands.send(Command::Dial(target.clone())).unwrap();
    let (mut established, mut closed) = (false, false);
    let _ = tokio::time::timeout(CLOSE_WATCH, async {
        while let Some((_, event)) = seen.recv().await {
            match event {
                Seen::Established { .. } => established = true,
                Seen::Closed { .. } => closed = true,
                Seen::DialFailed => return,
                Seen::Listening(_) | Seen::Stalled => {}
            }
            if closed {
                return;
            }
        }
    })
    .await;
    task.abort();
    (established, closed)
}

/// Slots of established connections the test fills: the default.
const ESTABLISHED_SLOTS: usize = 118;
/// Source addresses it takes: 118 slots at 16 per source prefix, so 7 full
/// addresses and an eighth with 6.
const PER_SOURCE: usize = 16;
/// Handshakes one source prefix may have in flight at once: the default pending
/// share, so a source fills its 16 slots in two rounds.
const PENDING_SHARE: usize = 8;
/// The timeouts of T2, a sixth to a third of the defaults, so that the test holds
/// the slots for 2.5 idle timeouts in 25 s: the node closes an idle connection
/// after 10 s (default 60 s, pinned by `timeouts_have_defaults_and_can_be_set`)
/// and ends a stream that is never finished after 4 s (default 30 s). A client
/// opens one such stream every 6 s.
const IDLE_SECS: &str = "10";
const REQUEST_TIMEOUT_SECS: &str = "4";
const STALL_EVERY: Duration = Duration::from_secs(6);
const HOLD: Duration = Duration::from_secs(25);

/// Whether the connection the probe `tag` dialed (the `Dial` command is
/// already sent) was closed within `CLOSE_WATCH`. Every other event goes to `stash`.
async fn dial_in_is_refused(
    seen: &mut mpsc::UnboundedReceiver<(usize, Seen)>,
    tag_configured: usize,
    stash: &mut Vec<(usize, Seen)>,
) -> bool {
    tokio::time::timeout(CLOSE_WATCH, async {
        let mut dialed = None;
        while let Some((tag, event)) = seen.recv().await {
            match event {
                Seen::Established {
                    connection,
                    dialer: true,
                } if tag == tag_configured => dialed = Some(connection),
                Seen::Closed { connection, .. }
                    if tag == tag_configured && Some(connection) == dialed =>
                {
                    return true;
                }
                other => stash.push((tag, other)),
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

/// Opens `total` connections from the addresses `127.0.0.1` onward, 16 for each
/// address, every client with a key of its own (the per-peer share of 4 does not
/// bind a fresh key), and returns the client tasks once the node holds all of
/// them. Each address opens its connections in rounds of the pending share, 8,
/// and every round ends when the node holds it, so that no address has more than
/// 8 handshakes in flight at once. What the node closes while it fills is
/// counted, and must be nothing.
async fn fill_established_slots(
    node: &RunningNode,
    total: usize,
    stalls: Stalls,
    sink: &mpsc::UnboundedSender<(usize, Seen)>,
    seen: &mut mpsc::UnboundedReceiver<(usize, Seen)>,
    stash: &mut Vec<(usize, Seen)>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let (mut established, mut closed) = (0, 0);
    let mut clients = Vec::new();
    for round in 0..PER_SOURCE / PENDING_SHARE {
        let in_round: Vec<usize> = (0..total)
            .filter(|slot| slot % PER_SOURCE / PENDING_SHARE == round)
            .collect();
        for slot in &in_round {
            let host = u8::try_from(slot / PER_SOURCE + 1).unwrap();
            let (commands, task) = spawn_probe(
                *slot,
                crate::common::test_keypair(),
                source(host),
                None,
                Some(stalls),
                sink.clone(),
            );
            commands.send(Command::Dial(node.address.clone())).unwrap();
            clients.push(task);
        }
        let round_end = established + in_round.len();
        while established < round_end {
            let Ok(Some((tag, event))) = tokio::time::timeout(WAIT, seen.recv()).await else {
                let failed = stash
                    .iter()
                    .filter(|(_, event)| matches!(event, Seen::DialFailed))
                    .count();
                panic!(
                    "round {round} did not finish: {established} established, {failed} dials failed"
                );
            };
            match event {
                Seen::Established { .. } if tag < ESTABLISHED_SLOTS => established += 1,
                Seen::Closed { .. } if tag < ESTABLISHED_SLOTS => closed += 1,
                other => stash.push((tag, other)),
            }
        }
    }
    assert_eq!(established, total);
    assert_eq!(closed, 0, "the node closed a connection while it filled");
    clients
}

/// Held for 2.5 idle timeouts by one stream that is never finished every 6 s: the node closes not
/// one of the connections.
async fn assert_slots_held_for_the_hold_time(
    node: &mut RunningNode,
    seen: &mut mpsc::UnboundedReceiver<(usize, Seen)>,
) {
    tokio::time::sleep(HOLD).await;
    node.catch_up();
    assert_eq!(
        node.connected.len(),
        ESTABLISHED_SLOTS + 1,
        "after {HOLD:?}"
    );
    while let Ok((tag, event)) = seen.try_recv() {
        if let Seen::Closed { cause, .. } = &event {
            assert!(
                tag >= ESTABLISHED_SLOTS,
                "client {tag} was closed after it filled the slots: {cause}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_addresses_of_at_most_sixteen_connections_hold_every_established_slot() {
    // P: a configured peer that listens on 127.0.0.35, so the node dials it at
    // start, and dials in from 127.0.0.34.
    let configured = &FAST_252;
    let configured_id = configured.peer_id();
    let node_key = next_node_identity();
    let stalls = Stalls {
        node: node_key.peer_id(),
        every: STALL_EVERY,
    };
    let (sink, mut seen) = mpsc::unbounded_channel();
    let tag_configured = ESTABLISHED_SLOTS;
    let (configured_commands, configured_task) = spawn_node_probe(
        tag_configured,
        configured,
        source(34),
        Some(source(35)),
        Some(stalls),
        sink.clone(),
    );
    let mut stash = Vec::new();
    let configured_address = listening_address(&mut seen, tag_configured, &mut stash).await;

    let node_dials = format!("{configured_address}/p2p/{configured_id}");
    let flags: Vec<String> = [
        "--peer",
        node_dials.as_str(),
        "--idle-timeout-secs",
        IDLE_SECS,
        "--request-timeout-secs",
        REQUEST_TIMEOUT_SECS,
        "--redial-secs",
        "1",
        // The reserve is off: this test pins the slots of a node that holds none
        // back, whatever its peer list.
        "--peer-reserved-slots",
        "0",
        // A client opens its first stream only after STALL_EVERY: the deadline
        // of a connection with no stream yet must not close it first.
        "--proof-deadline-secs",
        "30",
    ]
    .iter()
    .map(|flag| (*flag).to_owned())
    .collect();
    let mut node = RunningNode::start(&flags, &node_key).await;
    node.until("the node dials its configured peer", WAIT, |peers| {
        peers.contains(&configured_id)
    })
    .await;

    let clients = fill_established_slots(
        &node,
        ESTABLISHED_SLOTS,
        stalls,
        &sink,
        &mut seen,
        &mut stash,
    )
    .await;
    node.until("118 clients and the configured peer", WAIT, |peers| {
        peers.len() == ESTABLISHED_SLOTS + 1
    })
    .await;

    // The 17th connection from an address that already holds 16 is refused at
    // its handshake: it is never established (the share counts established
    // connections too).
    let (established, _) =
        dial_and_watch(crate::common::test_keypair(), source(1), &node.address).await;
    assert!(
        !established,
        "a 17th connection from one address was established"
    );

    // A client of a 9th address completes its handshake and is refused: every
    // established slot is taken.
    let (established, closed) =
        dial_and_watch(crate::common::test_keypair(), source(9), &node.address).await;
    assert!(
        established && closed,
        "established {established}, closed {closed}"
    );

    // The configured peer dialing in is refused too: with the reserve off, no
    // slot is held back for it.
    configured_commands
        .send(Command::Dial(node.address.clone()))
        .unwrap();
    let refused_dial_in = dial_in_is_refused(&mut seen, tag_configured, &mut stash).await;
    assert!(
        refused_dial_in,
        "the configured peer was not refused while the slots were full"
    );
    node.catch_up();
    assert_eq!(node.connected.len(), ESTABLISHED_SLOTS + 1);

    // The node's own dial to the configured peer is admitted at the node while
    // it is full: outgoing connections count per peer only.
    // The wait is on the disconnect event: the node redials every second, so
    // a poll of the state can miss the gap between the two.
    configured_commands
        .send(Command::Disconnect(node.peer))
        .unwrap();
    node.until_disconnected("the node loses the configured peer", WAIT, configured_id)
        .await;
    node.until("the node dials the configured peer again", WAIT, |peers| {
        peers.contains(&configured_id)
    })
    .await;

    assert_slots_held_for_the_hold_time(&mut node, &mut seen).await;
    for task in clients {
        task.abort();
    }
    configured_task.abort();
}

/// Slots that the strangers hold with 15 configured peers: the 118 established
/// slots less the default reserve of 15.
const STRANGER_SLOTS: usize = 103;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_fifteen_peers_listed_strangers_hold_103_slots_from_seven_addresses_and_a_configured_peer_still_gets_in()
 {
    // 15 distinct peer ids in `--peer`, so the reserve is its default of 15. None
    // of them is dialed: their addresses refuse the connection.
    let configured = crate::common::test_keypair();
    let configured_id = PeerId::from(configured.public());
    let mut listed = vec![configured_id];
    listed.extend((1..15).map(|_| PeerId::from(crate::common::test_keypair().public())));
    let mut flags = vec!["--redial-secs".to_owned(), "60".to_owned()];
    for peer in &listed {
        flags.extend([
            "--peer".to_owned(),
            format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}"),
        ]);
    }
    let node_key = next_node_identity();
    let stalls = Stalls {
        node: node_key.peer_id(),
        every: STALL_EVERY,
    };
    let mut node = RunningNode::start(&flags, &node_key).await;
    let (sink, mut seen) = mpsc::unbounded_channel();
    let mut stash = Vec::new();
    // Strangers need ceil(103 / 16) = 7 addresses to hold their slots.
    let clients =
        fill_established_slots(&node, STRANGER_SLOTS, stalls, &sink, &mut seen, &mut stash).await;

    // The 104th stranger, from an eighth address, completes its handshake and is
    // refused: the 15 slots that remain are the reserve.
    let (established, closed) =
        dial_and_watch(crate::common::test_keypair(), source(8), &node.address).await;
    assert!(
        established && closed,
        "a stranger: established {established}, closed {closed}"
    );
    // The reserve goes by the peer id that the handshake authenticated: another
    // key from the address of the configured peer is a stranger too.
    let (established, closed) =
        dial_and_watch(crate::common::test_keypair(), source(34), &node.address).await;
    assert!(
        established && closed,
        "another key from the address of the configured peer: established {established}, \
         closed {closed}"
    );

    // The configured peer dialing in from the same address keeps its connection.
    let (configured_sink, mut configured_seen) = mpsc::unbounded_channel();
    let (commands, task) = spawn_probe(
        ESTABLISHED_SLOTS,
        configured,
        source(34),
        None,
        Some(stalls),
        configured_sink,
    );
    commands.send(Command::Dial(node.address.clone())).unwrap();
    node.until("the configured peer is connected", WAIT, |peers| {
        peers.contains(&configured_id)
    })
    .await;
    while let Ok((_, event)) = configured_seen.try_recv() {
        assert!(
            !matches!(event, Seen::Closed { .. }),
            "the node closed the configured peer: {event:?}"
        );
    }
    task.abort();
    for client in clients {
        client.abort();
    }
}

/// How many streams the kept connection opens after the silent one was closed
/// before the test says it outlived the idle timeout.
const STALLS_AFTER_THE_IDLE_CLOSE: usize = 2;
/// A guard against a hang, not a pace: those streams come one every 2.5 s.
const STALLS_WITHIN: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_with_no_stream_closes_at_the_idle_timeout_and_one_with_a_stream_does_not() {
    // The control of the test above: the idle timeout is what frees a slot, and
    // a stream that is never finished every few seconds is what keeps it. Idle
    // timeout 3 s, streams ended at 2 s, a new one every 2.5 s.
    let flags = ["--idle-timeout-secs", "3", "--request-timeout-secs", "2"].map(str::to_owned);
    let node_key = next_node_identity();
    let stalls = Stalls {
        node: node_key.peer_id(),
        every: Duration::from_millis(2500),
    };
    let mut node = RunningNode::start(&flags, &node_key).await;
    let (sink, mut seen) = mpsc::unbounded_channel();
    let silent = crate::common::test_keypair();
    let silent_id = PeerId::from(silent.public());
    let kept = crate::common::test_keypair();
    let kept_id = PeerId::from(kept.public());
    let mut probes = Vec::new();
    for (tag, keypair, keeps, host) in [(0, silent, None, 2), (1, kept, Some(stalls), 3)] {
        let (commands, task) = spawn_probe(tag, keypair, source(host), None, keeps, sink.clone());
        commands.send(Command::Dial(node.address.clone())).unwrap();
        probes.push(task);
    }
    node.until_connected("both connect", WAIT, &[silent_id, kept_id])
        .await;
    node.until(
        "the silent connection is closed",
        Duration::from_secs(15),
        |peers| !peers.contains(&silent_id),
    )
    .await;
    // The idle one went after about 3 s. The other one has outlived that, and
    // it is still there after it opened two more streams: the streams, not the
    // time, are what keep it. The wait is on those streams, not on a clock.
    let mut opened = 0;
    while let Ok((tag, event)) = seen.try_recv() {
        assert!(
            !(tag == 1 && matches!(event, Seen::Closed { .. })),
            "the connection with a stream was closed: {event:?}"
        );
    }
    tokio::time::timeout(STALLS_WITHIN, async {
        while opened < STALLS_AFTER_THE_IDLE_CLOSE {
            match seen.recv().await.unwrap() {
                (1, Seen::Stalled) => opened += 1,
                (1, Seen::Closed { cause, .. }) => {
                    panic!("the connection with a stream was closed: {cause}")
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("{opened} of {STALLS_AFTER_THE_IDLE_CLOSE} streams opened within {STALLS_WITHIN:?}")
    });
    node.catch_up();
    assert!(node.connected.contains(&kept_id));
    assert!(!node.connected.contains(&silent_id));
    for task in probes {
        task.abort();
    }
}
