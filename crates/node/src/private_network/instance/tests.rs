// SPDX-License-Identifier: AGPL-3.0-only
//! Private instances over real sockets: who connects, what a host without the
//! key sees, and the connection counts of two networks of one node.

mod forwarding;
mod full_link;
mod serving;
mod summary;
mod target;

use std::{
    io::{Read as _, Write as _},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread,
};

use libp2p::{identify, multiaddr::Protocol, swarm::ListenError, tcp, yamux};
use tokio::net::TcpSocket;

use super::super::test_place::{Place, config, network};
use super::*;
use crate::{
    connection_gate::Refusal,
    logging::{subscriber, test_support::Capture},
};

/// A guard against a hang, never a pace.
const WAIT: Duration = Duration::from_secs(20);
/// What `pnet` writes on every connection before it reads: its nonce.
const PNET_NONCE: usize = 24;
const LOOPBACK_A: [&str; 4] = [
    "--private-network",
    "0a",
    "--private-listen",
    "0a=/ip4/127.0.0.1/tcp/0",
];

/// A node of the network `0a` with the key of the byte `key`, and `more` flags.
fn member(place: &mut Place, key: u8, more: &[&str]) -> PrivateInstance {
    place.seal(&network(0x0a), key);
    let mut instances = place.instances(&config(&[&LOOPBACK_A, more].concat()));
    assert_eq!(instances.len(), 1);
    instances.remove(0)
}

/// Runs `instance` until `found` gives a value for one of its events. A failure
/// shows the events that came instead.
async fn until<T>(
    instance: &mut PrivateInstance,
    mut found: impl FnMut(&SwarmEvent<PrivateBehaviourEvent>) -> Option<T>,
) -> T {
    let mut seen = Vec::new();
    let search = async {
        loop {
            let event = instance.swarm.select_next_some().await;
            seen.push(format!("{event:?}"));
            let value = found(&event);
            assert!(instance.on_event(event).is_none(), "the instance ended");
            if let Some(value) = value {
                return value;
            }
        }
    };
    let found = tokio::time::timeout(WAIT, search).await;
    found.unwrap_or_else(|_| panic!("no such event in {seen:#?}"))
}

/// The address of `instance` as a peer dials it.
async fn listening(instance: &mut PrivateInstance) -> Multiaddr {
    let address = until(instance, |event| match event {
        SwarmEvent::NewListenAddr { address, .. } => Some(address.clone()),
        _ => None,
    })
    .await;
    with_local_peer_id(address, instance.local_peer_id())
}

fn socket(address: &Multiaddr) -> SocketAddr {
    let mut parts = address.iter();
    match (parts.next(), parts.next()) {
        (Some(Protocol::Ip4(ip)), Some(Protocol::Tcp(port))) => (ip, port).into(),
        other => panic!("not an IPv4 address with a TCP port: {other:?}"),
    }
}

fn peer_flag(address: &Multiaddr) -> String {
    format!("0a={address}")
}

/// The program and the protocols a peer told `identify`.
fn identified(event: &SwarmEvent<PrivateBehaviourEvent>) -> Option<(String, Vec<String>)> {
    match event {
        SwarmEvent::Behaviour(PrivateBehaviourEvent::Identify(identify::Event::Received {
            info,
            ..
        })) => Some((
            info.agent_version.clone(),
            info.protocols.iter().map(ToString::to_string).collect(),
        )),
        _ => None,
    }
}

fn established(event: &SwarmEvent<PrivateBehaviourEvent>) -> Option<PeerId> {
    match event {
        SwarmEvent::ConnectionEstablished { peer_id, .. } => Some(*peer_id),
        _ => None,
    }
}

fn closed(event: &SwarmEvent<PrivateBehaviourEvent>) -> Option<()> {
    matches!(event, SwarmEvent::ConnectionClosed { .. }).then_some(())
}

fn dial_failed(event: &SwarmEvent<PrivateBehaviourEvent>) -> Option<()> {
    matches!(event, SwarmEvent::OutgoingConnectionError { .. }).then_some(())
}

/// Whether the event is a handshake that failed before any behaviour judged it.
fn handshake_failed(event: &SwarmEvent<PrivateBehaviourEvent>) -> Option<()> {
    match event {
        SwarmEvent::ConnectionEstablished { .. } => panic!("a connection without the key"),
        SwarmEvent::IncomingConnectionError {
            error: ListenError::Transport(_),
            ..
        } => Some(()),
        _ => None,
    }
}

#[tokio::test]
async fn two_nodes_with_one_key_connect_and_serve_identify_and_the_forwarding() {
    let (mut there, mut here) = (Place::new(), Place::new());
    let mut listener = member(&mut there, 7, &[]);
    let address = listening(&mut listener).await;
    let peer = peer_flag(&address);
    let mut dialer = member(&mut here, 7, &["--private-peer", &peer]);
    dialer.dial_missing_peers();
    let (of_dialer, of_listener) = tokio::join!(
        until(&mut listener, identified),
        until(&mut dialer, identified)
    );
    for (agent, mut protocols) in [of_dialer, of_listener] {
        assert_eq!(agent, concat!("pigeon-node/", env!("CARGO_PKG_VERSION")));
        protocols.sort();
        let served = [
            "/ipfs/id/1.0.0",
            "/ipfs/id/push/1.0.0",
            "/pigeon/member-forwarding/1",
        ];
        assert_eq!(protocols, served);
    }
    assert!(dialer.connected.contains(&listener.local_peer_id()));
    assert!(listener.connected.contains(&dialer.local_peer_id()));
}

/// The addresses that a peer told `identify`.
fn told_addresses(event: &SwarmEvent<PrivateBehaviourEvent>) -> Option<Vec<Multiaddr>> {
    match event {
        SwarmEvent::Behaviour(PrivateBehaviourEvent::Identify(identify::Event::Received {
            info,
            ..
        })) => Some(info.listen_addrs.clone()),
        _ => None,
    }
}

/// Both listen, and a listen address of the host is one of its networks.
#[tokio::test]
async fn a_peer_with_the_key_of_the_network_hears_no_listen_address_of_the_host() {
    let (mut there, mut here) = (Place::new(), Place::new());
    let mut listener = member(&mut there, 7, &[]);
    let peer = peer_flag(&listening(&mut listener).await);
    let mut dialer = member(&mut here, 7, &["--private-peer", &peer]);
    listening(&mut dialer).await;
    dialer.dial_missing_peers();

    let heard = tokio::join!(
        until(&mut listener, told_addresses),
        until(&mut dialer, told_addresses)
    );

    assert_eq!(heard, (Vec::new(), Vec::new()));
}

#[tokio::test]
async fn a_listed_peer_whose_connection_closed_is_dialled_again() {
    let (mut there, mut here) = (Place::new(), Place::new());
    let mut listener = member(&mut there, 7, &[]);
    let peer = peer_flag(&listening(&mut listener).await);
    let mut dialer = member(&mut here, 7, &["--private-peer", &peer]);
    dialer.dial_missing_peers();
    tokio::join!(
        until(&mut listener, established),
        until(&mut dialer, established)
    );
    listener
        .swarm
        .disconnect_peer_id(dialer.local_peer_id())
        .unwrap();
    tokio::join!(until(&mut listener, closed), until(&mut dialer, closed));
    assert!(listener.connected.is_empty());
    assert!(dialer.connected.is_empty());
    dialer.dial_missing_peers();
    tokio::join!(
        until(&mut listener, established),
        until(&mut dialer, established)
    );
}

#[tokio::test]
async fn a_failed_dial_writes_one_debug_line_with_the_network_and_the_peer() {
    let mut place = Place::new();
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let nobody = PeerId::random();
    let peer = format!("0a=/ip4/127.0.0.1/tcp/{port}/p2p/{nobody}");
    let mut dialer = member(&mut place, 7, &["--private-peer", &peer]);
    let capture = Capture::default();
    // The test runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), Some("debug")));
    dialer.dial_missing_peers();
    until(&mut dialer, dial_failed).await;
    drop(guard);
    let log = capture.text();
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("private dial failed"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    for part in ["DEBUG", dialer.name.as_str(), &nobody.to_string()] {
        assert!(lines[0].contains(part), "no {part} in {}", lines[0]);
    }
}

/// Copies one connection between `front` and `node` and returns how many bytes
/// went to the node and came from it.
fn relay_once(front: &TcpListener, node: SocketAddr) -> (usize, usize) {
    let (mut dialer, _) = front.accept().unwrap();
    let mut target = TcpStream::connect(node).unwrap();
    let mut dialer_reads = dialer.try_clone().unwrap();
    let mut target_reads = target.try_clone().unwrap();
    let back = thread::spawn(move || copy(&mut target_reads, &mut dialer));
    let forth = copy(&mut dialer_reads, &mut target);
    (forth, back.join().unwrap())
}

/// Copies until one side closes, then closes the other; the bytes it read.
fn copy(from: &mut TcpStream, to: &mut TcpStream) -> usize {
    let mut buffer = [0_u8; 4096];
    let mut copied = 0;
    while let Ok(read @ 1..) = from.read(&mut buffer) {
        copied += read;
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
    copied
}

#[tokio::test]
async fn a_node_with_another_key_fails_before_tls() {
    let (mut there, mut here) = (Place::new(), Place::new());
    let mut listener = member(&mut there, 7, &["--handshake-timeout-secs", "2"]);
    let address = listening(&mut listener).await;
    let front = TcpListener::bind("127.0.0.1:0").unwrap();
    let through = Multiaddr::from(std::net::Ipv4Addr::LOCALHOST)
        .with(Protocol::Tcp(front.local_addr().unwrap().port()))
        .with(Protocol::P2p(listener.local_peer_id()));
    let node = socket(&address);
    // A plain thread: the runtime would wait for ever for a relay with no dial.
    let (tell, counts) = tokio::sync::oneshot::channel();
    thread::spawn(move || tell.send(relay_once(&front, node)));
    let peer = peer_flag(&through);
    let mut dialer = member(
        &mut here,
        8,
        &["--private-peer", &peer, "--handshake-timeout-secs", "2"],
    );
    dialer.dial_missing_peers();
    tokio::join!(
        until(&mut listener, handshake_failed),
        until(&mut dialer, dial_failed)
    );
    let counts = tokio::time::timeout(WAIT, counts).await.unwrap();
    let (to_node, from_node) = counts.unwrap();
    assert_eq!(from_node, PNET_NONCE, "the node answered a wrong key");
    // The nonce and the two lines of the protocol choice, each behind its length
    // byte. A first message of TLS would add more than a thousand bytes.
    let choice = "/multistream/1.0.0\n".len() + "/tls/1.0.0\n".len() + 2;
    assert_eq!(to_node, PNET_NONCE + choice);
    assert!(listener.connected.is_empty());
    assert!(dialer.connected.is_empty());
}

#[tokio::test]
async fn a_dialer_without_a_key_never_connects() {
    let mut there = Place::new();
    let mut listener = member(&mut there, 7, &["--handshake-timeout-secs", "2"]);
    let address = listening(&mut listener).await;
    let mut plain = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| libp2p::swarm::dummy::Behaviour)
        .unwrap()
        .build();
    plain.dial(address).unwrap();
    let outcome = async {
        loop {
            match plain.select_next_some().await {
                SwarmEvent::ConnectionEstablished { .. } => panic!("connected without the key"),
                SwarmEvent::OutgoingConnectionError { .. } => return,
                _ => {}
            }
        }
    };
    tokio::join!(outcome, until(&mut listener, handshake_failed));
    assert!(listener.connected.is_empty());
}

/// Everything the node at `node` sends to a host that writes `sent`.
fn bytes_from(node: SocketAddr, sent: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(node).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.write_all(sent).unwrap();
    let mut received = Vec::new();
    // The node may end the connection with a reset: what came before counts.
    let _ = stream.read_to_end(&mut received);
    received
}

#[tokio::test]
async fn a_host_without_the_key_reads_24_bytes_and_then_silence() {
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &["--handshake-timeout-secs", "2"]);
    let node = socket(&listening(&mut instance).await);
    let running = tokio::spawn(instance.run());
    let hello = b"\x13/multistream/1.0.0\n";
    let cases: [&[u8]; 3] = [
        b"",
        &[0x5a; PNET_NONCE],
        &[&[0x5a; PNET_NONCE], &hello[..]].concat(),
    ];
    for sent in cases {
        let sent = sent.to_vec();
        let length = sent.len();
        let received = tokio::task::spawn_blocking(move || bytes_from(node, &sent))
            .await
            .unwrap();
        assert_eq!(received.len(), PNET_NONCE, "after {length} bytes");
    }
    assert!(!running.is_finished(), "a stranger ended the instance");
    running.abort();
}

#[tokio::test]
async fn a_full_network_refuses_while_another_network_of_the_node_admits() {
    let mut place = Place::new();
    for id in [0x0a, 0x0b] {
        place.seal(&network(id), id);
    }
    let node = config(&[
        "--private-network",
        "0a,0b",
        "--private-listen",
        "0a=/ip4/127.0.0.1/tcp/0,0b=/ip4/127.0.0.1/tcp/0",
        "--private-max-incoming-connections",
        "1",
    ]);
    let mut instances = place.instances(&node);
    let mut second = instances.pop().unwrap();
    let mut first = instances.pop().unwrap();
    let (to_first, to_second) = (listening(&mut first).await, listening(&mut second).await);
    assert_ne!(first.local_peer_id(), second.local_peer_id());
    assert_ne!(socket(&to_first).port(), socket(&to_second).port());

    let client = |id: &str, address: &Multiaddr| {
        let mut place = Place::new();
        let byte = u8::from_str_radix(id, 16).unwrap();
        place.seal(&network(byte), byte);
        let (listen, peer) = (
            format!("{id}=/ip4/127.0.0.1/tcp/0"),
            format!("{id}={address}"),
        );
        let flags = ["--private-network", id, "--private-listen", &listen];
        let config = config(&[&flags[..], &["--private-peer", &peer]].concat());
        (place.instances(&config).remove(0), place)
    };
    let (mut one, _one_place) = client("0a", &to_first);
    listening(&mut one).await;
    one.dial_missing_peers();
    tokio::join!(until(&mut first, established), until(&mut one, established));

    let (mut two, _two_place) = client("0a", &to_first);
    listening(&mut two).await;
    two.dial_missing_peers();
    let denied = until(&mut first, |event| match event {
        SwarmEvent::ConnectionEstablished { .. } => panic!("over the share of the network"),
        SwarmEvent::IncomingConnectionError {
            error: ListenError::Denied { cause },
            ..
        } => Some(cause.downcast_ref::<Refusal>().copied()),
        _ => None,
    });
    let refused = until(&mut two, |event| match event {
        SwarmEvent::ConnectionEstablished { .. } => panic!("over the share of the network"),
        SwarmEvent::OutgoingConnectionError { .. } => Some(()),
        _ => None,
    });
    let (denied, ()) = tokio::join!(denied, refused);
    // All clients have one source, whose cap is never above the share of 1: the
    // refusal comes before the handshake.
    assert_eq!(denied, Some(Refusal::PerPrefix));

    let (mut three, _three_place) = client("0b", &to_second);
    listening(&mut three).await;
    three.dial_missing_peers();
    tokio::join!(
        until(&mut second, established),
        until(&mut three, established)
    );
    let admitted = |instance: &PrivateInstance| {
        let gate = &instance.swarm.behaviour().limits;
        gate.ledger().established_incoming()
    };
    assert_eq!((admitted(&first), admitted(&second)), (1, 1));
}

/// What the gate of `instance` says to the next incoming connection.
async fn verdict(instance: &mut PrivateInstance) -> Result<(), Refusal> {
    until(instance, |event| match event {
        SwarmEvent::IncomingConnection { .. } => Some(Ok(())),
        SwarmEvent::IncomingConnectionError {
            error: ListenError::Denied { cause },
            ..
        } => Some(Err(*cause.downcast_ref::<Refusal>().unwrap())),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn a_listed_peer_connects_while_silent_strangers_hold_every_open_slot() {
    let (mut there, mut here) = (Place::new(), Place::new());
    // The node lists 127.0.0.1 at a port where nobody listens, and never dials it.
    let listed = format!("0a=/ip4/127.0.0.1/tcp/9/p2p/{}", PeerId::random());
    let mut listener = member(
        &mut there,
        7,
        &[
            "--private-peer",
            &listed,
            "--max-pending-incoming",
            "11",
            "--max-pending-per-prefix",
            "1",
            "--max-pending-per-ipv6-48",
            "1",
            "--max-pending-per-ipv6-32",
            "11",
            "--handshake-timeout-secs",
            "10",
        ],
    );
    let to_listener = listening(&mut listener).await;
    let node = socket(&to_listener);
    let mut silent = Vec::new();
    for host in 2..=20 {
        let source = TcpSocket::new_v4().unwrap();
        source
            .bind(SocketAddr::from(([127, 0, 0, host], 0)))
            .unwrap();
        let stream = source.connect(node).await.unwrap();
        if let Err(refusal) = verdict(&mut listener).await {
            assert_eq!(refusal, Refusal::PendingIncoming);
            break;
        }
        silent.push(stream);
    }

    let mut peer = member(&mut here, 7, &["--private-peer", &peer_flag(&to_listener)]);
    peer.dial_missing_peers();
    let served = async {
        assert_eq!(verdict(&mut listener).await, Ok(()), "the listed address");
        until(&mut listener, established).await
    };
    let (connected, _) = tokio::join!(served, until(&mut peer, established));

    assert_eq!(connected, peer.local_peer_id());
    let ledger = listener.swarm.behaviour().limits.ledger();
    assert_eq!(
        ledger.pending_incoming(),
        silent.len(),
        "a slot was given up"
    );
    assert_eq!(silent.len(), 9);
}

#[tokio::test]
async fn a_closed_listener_ends_the_instance_with_its_name() {
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &[]);
    let id = until(&mut instance, |event| match event {
        SwarmEvent::NewListenAddr { listener_id, .. } => Some(*listener_id),
        _ => None,
    })
    .await;
    assert!(instance.swarm.remove_listener(id));
    let name = instance.name.clone();
    let mut running = RunningNetworks::start(vec![instance]);
    assert_eq!(running.networks(), [network(0x0a)]);
    let ended = tokio::time::timeout(WAIT, running.ended()).await.unwrap();
    assert!(
        matches!(&ended, InstanceEnded::ListenerClosed { network, .. } if *network == name),
        "{ended}"
    );
}

#[tokio::test]
async fn a_failed_task_ends_the_node_with_the_name_of_its_network() {
    let mut place = Place::new();
    for id in [0x0a, 0x0b] {
        place.seal(&network(id), id);
    }
    let node = config(&[
        "--private-network",
        "0a,0b",
        "--private-listen",
        "0a=/ip4/127.0.0.1/tcp/0,0b=/ip4/127.0.0.1/tcp/0",
    ]);
    let instances = place.instances(&node);
    assert_eq!(instances.len(), 2);
    let mut names: Vec<String> = instances
        .iter()
        .map(|instance| instance.name.as_str().to_owned())
        .collect();
    let mut running = RunningNetworks::start(instances);
    // Stands for a panic: both end the task from outside with a `JoinError`.
    running.tasks.abort_all();
    let mut ended = Vec::new();
    for _ in 0..2 {
        let failed = tokio::time::timeout(WAIT, running.ended()).await.unwrap();
        let InstanceEnded::Task {
            network: Some(network),
            ..
        } = &failed
        else {
            panic!("{failed}");
        };
        assert!(failed.to_string().contains(network.as_str()), "{failed}");
        ended.push(network.as_str().to_owned());
    }
    names.sort();
    ended.sort();
    assert_eq!(ended, names);
}

#[tokio::test]
async fn a_node_without_a_private_network_never_ends_for_one() {
    let mut running = RunningNetworks::start(Vec::new());
    let waited = tokio::time::timeout(Duration::from_millis(50), running.ended()).await;
    assert!(waited.is_err(), "ended with no instance");
}

/// The public instance of the same node may be a relay and ask relays.
#[tokio::test]
async fn a_private_instance_has_no_relay_transport_and_dials_and_listens_through_none() {
    let mut place = Place::new();
    let options = ["--relay-server", "true", "--relays", "8"];
    let mut instance = member(&mut place, 1, &options);
    let relay = PeerId::random();
    let at: Multiaddr = format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay}/p2p-circuit")
        .parse()
        .unwrap();

    let listens = instance.swarm.listen_on(at.clone());
    let dials = instance
        .swarm
        .dial(at.with(Protocol::P2p(PeerId::random())));

    assert!(matches!(
        listens,
        Err(libp2p::TransportError::MultiaddrNotSupported(_))
    ));
    assert!(matches!(
        dials,
        Err(libp2p::swarm::DialError::Denied { .. })
    ));
}
