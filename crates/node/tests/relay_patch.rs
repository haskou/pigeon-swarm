// SPDX-License-Identifier: AGPL-3.0-only
//! What the vendored `libp2p-relay` 0.22.0 changes (`vendor/libp2p-relay`, `PIGEON-PATCH.md`), on
//! real QUIC connections over loopback: no peer stops a relay or its client, the relay counts and
//! caps the bytes of a circuit, asks the node for each place and gives each place back, and a
//! client does nothing for a listener or a dial that is gone.
//!
//! The side under test is a real swarm. The other side is mostly a [`ScriptedPeer`]: it speaks the
//! relay protocol by hand over a real connection, so that it can also stop reading, answer
//! nonsense or stay silent. Its flow control window says how much the swarm can write to it before
//! it reads. The library measures real time, so the reservations and circuits here are short.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    error::Error,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Waker},
    time::{Duration, Instant, SystemTime},
};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    core::{
        ConnectedPoint, Endpoint, Transport,
        multiaddr::Protocol,
        muxing::StreamMuxer,
        transport::{DialOpts, ListenerId, PortUse, TransportEvent},
    },
    futures::{AsyncReadExt, AsyncWriteExt, StreamExt},
    identity::Keypair,
    ping, quic, relay,
    swarm::{
        ConnectionId, FromSwarm, NetworkBehaviour, StreamProtocol, SwarmEvent,
        behaviour::ConnectionEstablished,
    },
    tls, yamux,
};
use tokio::time;

/// The longest any exchange of this file may take.
const WAIT_LIMIT: Duration = Duration::from_secs(30);

const RELAY_KEY: u8 = 1;
const TARGET_KEY: u8 = 2;
const SOURCE_KEY: u8 = 3;
const SECOND_RELAY_KEY: u8 = 4;

/// Runs `future` and fails the test instead of hanging.
async fn within<T>(future: impl Future<Output = T>) -> T {
    time::timeout(WAIT_LIMIT, future)
        .await
        .expect("the exchange did not finish in time")
}

/// The identity of one role; the tests need distinct keys, not unpredictable ones.
fn keypair(role: u8) -> Keypair {
    Keypair::ed25519_from_bytes([role; 32]).unwrap()
}

fn peer_id(role: u8) -> PeerId {
    keypair(role).public().to_peer_id()
}

fn loopback() -> Multiaddr {
    "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap()
}

/// The seconds since 1970, as a relay writes the end of a reservation.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---- The messages of the relay protocol, written and read by hand ----

const RESERVE: u64 = 0;
const HOP_CONNECT: u64 = 1;
const HOP_STATUS: u64 = 2;
const STOP_STATUS: u64 = 1;

const OK: u64 = 100;
const RESOURCE_LIMIT_EXCEEDED: u64 = 201;
const PERMISSION_DENIED: u64 = 202;
const NO_RESERVATION: u64 = 204;

/// The field that holds the status of a HOP message.
const HOP_STATUS_FIELD: u8 = 5;

fn varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 0x80 {
        bytes.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    bytes.push(value.to_le_bytes()[0]);
    bytes
}

/// A protobuf field that holds a number.
fn number(field: u8, value: u64) -> Vec<u8> {
    [vec![field << 3], varint(value)].concat()
}

/// A protobuf field that holds bytes or a message.
fn bytes(field: u8, value: &[u8]) -> Vec<u8> {
    [
        vec![field << 3 | 2],
        varint(value.len() as u64),
        value.to_vec(),
    ]
    .concat()
}

/// A message as it goes on the stream: its fields behind their length.
fn frame(fields: &[Vec<u8>]) -> Vec<u8> {
    let message = fields.concat();
    [varint(message.len() as u64), message].concat()
}

fn reserve_request() -> Vec<u8> {
    frame(&[number(1, RESERVE)])
}

fn connect_request(target: PeerId) -> Vec<u8> {
    frame(&[
        number(1, HOP_CONNECT),
        bytes(2, &bytes(1, &target.to_bytes())),
    ])
}

/// The answer of a target to a circuit.
fn stop_answer(status: u64) -> Vec<u8> {
    frame(&[number(1, STOP_STATUS), number(4, status)])
}

/// The answer of a relay that grants a reservation until `expire`, reachable at `addresses`.
fn reservation(expire: u64, addresses: &[Multiaddr]) -> Vec<u8> {
    let mut reservation = number(1, expire);
    for address in addresses {
        reservation.extend(bytes(2, address.as_ref()));
    }
    frame(&[
        number(1, HOP_STATUS),
        bytes(3, &reservation),
        number(HOP_STATUS_FIELD, OK),
    ])
}

async fn read_varint(stream: &mut quic::Stream) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        value |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            break;
        }
    }
    Ok(value)
}

/// The next message on the stream, without its length and not one byte beyond it.
async fn read_frame(stream: &mut quic::Stream) -> io::Result<Vec<u8>> {
    let length = read_varint(stream).await?;
    let mut message = vec![0; usize::try_from(length).unwrap()];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

/// The number in `field` of a message, which holds only numbers and byte fields.
fn number_in(mut message: &[u8], field: u8) -> Option<u64> {
    fn take(message: &mut &[u8]) -> u64 {
        let mut value = 0;
        let mut shift = 0;
        while let Some((byte, rest)) = message.split_first() {
            *message = rest;
            value |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        value
    }
    while !message.is_empty() {
        let tag = take(&mut message);
        let value = take(&mut message);
        if tag & 7 == 2 {
            message = &message[usize::try_from(value).unwrap()..];
        } else if tag >> 3 == u64::from(field) {
            return Some(value);
        }
    }
    None
}

/// Returns when the other side has dropped the stream, which a client does as soon as it has read
/// the answer to its request.
async fn until_the_reader_is_gone(stream: &mut quic::Stream) {
    while stream.write_all(&[0]).await.is_ok() {
        time::sleep(Duration::from_millis(1)).await;
    }
}

/// The status of the next HOP message on the stream.
async fn hop_status(stream: &mut quic::Stream) -> u64 {
    number_in(&read_frame(stream).await.unwrap(), HOP_STATUS_FIELD).unwrap()
}

// ---- The scripted side ----

const MULTISTREAM: &str = "/multistream/1.0.0";

fn negotiation_line(text: &str) -> Vec<u8> {
    frame(&[format!("{text}\n").into_bytes()])
}

async fn expect_line(stream: &mut quic::Stream, text: &str) {
    let line = read_frame(stream).await.unwrap();
    assert_eq!(String::from_utf8(line).unwrap(), format!("{text}\n"));
}

/// The end of a real connection that opens and accepts streams itself and speaks for itself.
struct ScriptedPeer {
    connection: quic::Connection,
}

impl ScriptedPeer {
    async fn dial(role: u8, address: &Multiaddr) -> Self {
        Self::dial_with_window(role, address, None).await
    }

    /// `window` bytes of each stream can be on their way to this peer before it reads.
    async fn dial_with_window(role: u8, address: &Multiaddr, window: Option<u32>) -> Self {
        let mut config = quic::Config::new(&keypair(role));
        if let Some(window) = window {
            config.max_stream_data = window;
        }
        let options = DialOpts {
            role: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        let dial = quic::tokio::Transport::new(config)
            .dial(address.clone(), options)
            .unwrap();
        Self {
            connection: dial.await.unwrap().1,
        }
    }

    /// Opens a stream for `protocol` and sends `message` on it.
    async fn ask(&mut self, protocol: &StreamProtocol, message: &[u8]) -> quic::Stream {
        let mut stream = poll_fn(|cx| Pin::new(&mut self.connection).poll_outbound(cx))
            .await
            .unwrap();
        for line in [MULTISTREAM, protocol.as_ref()] {
            stream.write_all(&negotiation_line(line)).await.unwrap();
        }
        for line in [MULTISTREAM, protocol.as_ref()] {
            expect_line(&mut stream, line).await;
        }
        stream.write_all(message).await.unwrap();
        stream
    }

    /// Accepts the next stream, which has to be for `protocol`.
    async fn accept(&mut self, protocol: &StreamProtocol) -> quic::Stream {
        let mut stream = poll_fn(|cx| Pin::new(&mut self.connection).poll_inbound(cx))
            .await
            .unwrap();
        for line in [MULTISTREAM, protocol.as_ref()] {
            expect_line(&mut stream, line).await;
            stream.write_all(&negotiation_line(line)).await.unwrap();
        }
        stream
    }

    /// Accepts the next stream, which has to be for `protocol`, and reads its first message.
    async fn asked(&mut self, protocol: &StreamProtocol) -> quic::Stream {
        let mut stream = self.accept(protocol).await;
        read_frame(&mut stream).await.unwrap();
        stream
    }

    /// Asks the relay for a reservation and returns the status that it answers.
    async fn reserve(&mut self) -> u64 {
        let mut stream = self
            .ask(&relay::HOP_PROTOCOL_NAME, &reserve_request())
            .await;
        hop_status(&mut stream).await
    }
}

/// A relay that a test answers for.
struct ScriptedRelay {
    transport: quic::tokio::Transport,
    peer: PeerId,
    address: Multiaddr,
}

impl ScriptedRelay {
    async fn start(role: u8) -> Self {
        let mut transport = quic::tokio::Transport::new(quic::Config::new(&keypair(role)));
        transport.listen_on(ListenerId::next(), loopback()).unwrap();
        let event = within(poll_fn(|cx| Pin::new(&mut transport).poll(cx))).await;
        let TransportEvent::NewAddress { listen_addr, .. } = event else {
            panic!("the relay did not start: {event:?}");
        };
        Self {
            transport,
            peer: peer_id(role),
            address: listen_addr,
        }
    }

    /// The address that asks this relay for a reservation.
    fn circuit(&self) -> Multiaddr {
        self.address
            .clone()
            .with(Protocol::P2p(self.peer))
            .with(Protocol::P2pCircuit)
    }

    /// The next node that connects.
    async fn guest(&mut self) -> ScriptedPeer {
        loop {
            let event = poll_fn(|cx| Pin::new(&mut self.transport).poll(cx)).await;
            if let TransportEvent::Incoming { upgrade, .. } = event {
                return ScriptedPeer {
                    connection: upgrade.await.unwrap().1,
                };
            }
        }
    }

    /// The answer of a relay that keeps the rules: an hour, at its own address.
    fn honest_answer(&self) -> Vec<u8> {
        let address = self.address.clone().with(Protocol::P2p(self.peer));
        reservation(unix_now() + 3_600, &[address])
    }
}

// ---- The side under test ----

/// A swarm with the events that it had so far. It runs only while a test runs something beside
/// it, in the task of the test: a panic in the swarm fails the test.
struct Node<B: NetworkBehaviour> {
    swarm: Swarm<B>,
    events: Vec<SwarmEvent<B::ToSwarm>>,
}

impl<B: NetworkBehaviour> Node<B> {
    fn new(swarm: Swarm<B>) -> Self {
        Self {
            swarm,
            events: Vec::new(),
        }
    }

    /// Runs `script` beside the swarm.
    async fn during<T>(&mut self, script: impl Future<Output = T>) -> T {
        let mut script = std::pin::pin!(script);
        within(async {
            loop {
                tokio::select! {
                    result = &mut script => return result,
                    event = self.swarm.select_next_some() => self.events.push(event),
                }
            }
        })
        .await
    }

    /// Runs the swarm until `wanted` finds something in the events so far.
    async fn until<T>(&mut self, wanted: impl Fn(&[SwarmEvent<B::ToSwarm>]) -> Option<T>) -> T {
        within(async {
            loop {
                if let Some(found) = wanted(&self.events) {
                    return found;
                }
                let event = self.swarm.select_next_some().await;
                self.events.push(event);
            }
        })
        .await
    }
}

/// What the relay asked the node.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    Reservation {
        peer: PeerId,
        connection: ConnectionId,
        address: Multiaddr,
        renewal: bool,
    },
    Circuit {
        source: PeerId,
        connection: ConnectionId,
        address: Multiaddr,
        target: PeerId,
    },
}

/// The places of a relay as the node of this file gives them out, how many are taken and what the
/// relay asked for. A renewal is always granted.
#[derive(Clone)]
struct Places {
    most_reservations: usize,
    reservations: Arc<AtomicUsize>,
    circuits: Arc<AtomicUsize>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

/// One taken place, free again when it is dropped.
struct Place(Arc<AtomicUsize>);

impl Place {
    fn permit(taken: &Arc<AtomicUsize>) -> relay::Permit {
        taken.fetch_add(1, Ordering::SeqCst);
        relay::Permit::new(Self(Arc::clone(taken)))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Places {
    fn new(most_reservations: usize) -> Self {
        Self {
            most_reservations,
            reservations: Arc::default(),
            circuits: Arc::default(),
            asked: Arc::default(),
        }
    }

    fn reservations(&self) -> usize {
        self.reservations.load(Ordering::SeqCst)
    }

    fn circuits(&self) -> usize {
        self.circuits.load(Ordering::SeqCst)
    }
}

impl relay::Admission for Places {
    fn admit_reservation(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        renewal: bool,
    ) -> Option<relay::Permit> {
        self.asked.lock().unwrap().push(Asked::Reservation {
            peer,
            connection,
            address: address.clone(),
            renewal,
        });
        (renewal || self.reservations() < self.most_reservations)
            .then(|| Place::permit(&self.reservations))
    }

    fn admit_circuit(
        &mut self,
        source: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        target: PeerId,
    ) -> Option<relay::Permit> {
        self.asked.lock().unwrap().push(Asked::Circuit {
            source,
            connection,
            address: address.clone(),
            target,
        });
        Some(Place::permit(&self.circuits))
    }
}

/// A relay under test: its swarm, where it listens, its places and its counter.
struct Relay {
    node: Node<relay::Behaviour>,
    address: Multiaddr,
    places: Places,
    relayed_bytes: Arc<AtomicU64>,
}

impl Relay {
    async fn start(limits: relay::Limits) -> Self {
        Self::with_places(limits, Places::new(usize::MAX)).await
    }

    async fn with_places(limits: relay::Limits, places: Places) -> Self {
        let relayed_bytes = Arc::new(AtomicU64::new(0));
        let config = relay::Config::new(limits, places.clone(), Arc::clone(&relayed_bytes));
        let swarm = SwarmBuilder::with_existing_identity(keypair(RELAY_KEY))
            .with_tokio()
            .with_quic()
            .with_behaviour(|key| relay::Behaviour::new(key.public().to_peer_id(), config.unwrap()))
            .unwrap()
            .build();
        let mut node = Node::new(swarm);
        node.swarm.listen_on(loopback()).unwrap();
        let address = node.until(first_listen_address).await;
        // A relay offers its protocol once it has an address of its own. Three of them make its
        // answer to a reservation longer than the window of a peer that does not read.
        for port in 1..=3 {
            let address = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
            node.swarm.add_external_address(address);
        }
        Self {
            node,
            address,
            places,
            relayed_bytes,
        }
    }

    fn relayed_bytes(&self) -> u64 {
        self.relayed_bytes.load(Ordering::SeqCst)
    }

    /// Runs the relay until `taken` reservations hold a place.
    async fn until_reservations(&mut self, taken: usize) {
        let places = self.places.clone();
        self.node
            .during(async {
                while places.reservations() != taken {
                    time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
    }

    /// Runs the relay until `taken` circuits hold a place.
    async fn until_circuits(&mut self, taken: usize) {
        let places = self.places.clone();
        self.node
            .during(async {
                while places.circuits() != taken {
                    time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
    }

    async fn until_reservation_ended(&mut self) {
        self.node
            .until(|events| {
                events
                    .iter()
                    .any(|event| {
                        matches!(
                            event,
                            SwarmEvent::Behaviour(relay::Event::ReservationTimedOut { .. })
                        )
                    })
                    .then_some(())
            })
            .await;
    }

    /// A peer that holds a reservation and has not read the answer to it.
    async fn peer_with_an_unread_answer(&mut self) -> (ScriptedPeer, quic::Stream) {
        let address = self.address.clone();
        let peer_and_stream = self
            .node
            .during(async {
                let mut peer =
                    ScriptedPeer::dial_with_window(TARGET_KEY, &address, Some(LESS_THAN_AN_ANSWER))
                        .await;
                let unread = peer
                    .ask(&relay::HOP_PROTOCOL_NAME, &reserve_request())
                    .await;
                (peer, unread)
            })
            .await;
        self.until_reservations(1).await;
        peer_and_stream
    }

    /// A target with a reservation.
    async fn target(&mut self) -> ScriptedPeer {
        let address = self.address.clone();
        self.node
            .during(async {
                let mut target = ScriptedPeer::dial(TARGET_KEY, &address).await;
                assert_eq!(target.reserve().await, OK);
                target
            })
            .await
    }

    async fn source(&mut self) -> ScriptedPeer {
        let address = self.address.clone();
        self.node
            .during(ScriptedPeer::dial(SOURCE_KEY, &address))
            .await
    }

    /// A circuit that both ends accepted; no byte went through it.
    async fn circuit(&mut self) -> Circuit {
        let mut target = self.target().await;
        let mut source = self.source().await;
        let (source_stream, target_stream) = self
            .node
            .during(open_circuit(&mut source, &mut target))
            .await;
        Circuit {
            source,
            target,
            source_stream,
            target_stream,
        }
    }

    /// Whether the circuit that ended first did so with an error.
    async fn circuit_failed(&mut self) -> bool {
        self.node
            .until(|events| {
                events.iter().find_map(|event| match event {
                    SwarmEvent::Behaviour(relay::Event::CircuitClosed { error, .. }) => {
                        Some(error.is_some())
                    }
                    _ => None,
                })
            })
            .await
    }
}

struct Circuit {
    source: ScriptedPeer,
    target: ScriptedPeer,
    source_stream: quic::Stream,
    target_stream: quic::Stream,
}

async fn open_circuit(
    source: &mut ScriptedPeer,
    target: &mut ScriptedPeer,
) -> (quic::Stream, quic::Stream) {
    let mut source_stream = source
        .ask(
            &relay::HOP_PROTOCOL_NAME,
            &connect_request(peer_id(TARGET_KEY)),
        )
        .await;
    let mut target_stream = target.asked(&relay::STOP_PROTOCOL_NAME).await;
    target_stream.write_all(&stop_answer(OK)).await.unwrap();
    assert_eq!(hop_status(&mut source_stream).await, OK);
    (source_stream, target_stream)
}

/// Everything that still comes on the stream.
async fn rest_of(stream: &mut quic::Stream) -> Vec<u8> {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    rest
}

/// Limits that no test reaches unless it lowers one.
fn wide_limits() -> relay::Limits {
    relay::Limits {
        reservation_duration: Duration::from_secs(600),
        max_circuit_duration: Duration::from_secs(60),
        max_circuit_bytes: 1 << 20,
    }
}

fn first_listen_address<E>(events: &[SwarmEvent<E>]) -> Option<Multiaddr> {
    listen_addresses(events).into_iter().next()
}

/// Every address that the swarm said it listens on, in order.
fn listen_addresses<E>(events: &[SwarmEvent<E>]) -> Vec<Multiaddr> {
    events
        .iter()
        .filter_map(|event| match event {
            SwarmEvent::NewListenAddr { address, .. } => Some(address.clone()),
            _ => None,
        })
        .collect()
}

type Client = Node<relay::client::Behaviour>;

/// A node that can ask relays for reservations.
fn client_node(role: u8) -> Client {
    Node::new(
        SwarmBuilder::with_existing_identity(keypair(role))
            .with_tokio()
            .with_quic()
            .with_relay_client(tls::Config::new, yamux::Config::default)
            .unwrap()
            .with_behaviour(|_, client| client)
            .unwrap()
            .build(),
    )
}

/// How a request for a reservation ended for the client.
#[derive(Debug, PartialEq, Eq)]
enum Reserved {
    /// The client listens; these are all addresses that it said it listens on.
    At(Vec<Multiaddr>),
    /// The answer has an end that the client does not take.
    BadExpiry,
    /// The listener is gone and nothing says why, or something else than the end does.
    Lost,
}

impl Client {
    /// How the request of `listener` ended.
    async fn outcome(&mut self, listener: ListenerId) -> Reserved {
        self.until(|events| {
            events.iter().find_map(|event| match event {
                SwarmEvent::NewListenAddr { listener_id, .. } if *listener_id == listener => {
                    Some(Reserved::At(listen_addresses(events)))
                }
                SwarmEvent::ListenerClosed {
                    listener_id,
                    reason,
                    ..
                } if *listener_id == listener => Some(match reason {
                    Err(error) if is_bad_expiry(error) => Reserved::BadExpiry,
                    _ => Reserved::Lost,
                }),
                _ => None,
            })
        })
        .await
    }

    /// Asks `relay` for a reservation, which answers `answer`.
    async fn reserve_with(&mut self, relay: &mut ScriptedRelay, answer: Vec<u8>) -> Reserved {
        let listener = self.swarm.listen_on(relay.circuit()).unwrap();
        let _guest = self
            .during(async {
                let mut guest = relay.guest().await;
                let mut request = guest.asked(&relay::HOP_PROTOCOL_NAME).await;
                request.write_all(&answer).await.unwrap();
                (guest, request)
            })
            .await;
        self.outcome(listener).await
    }

    /// The address at which this client is found through `relay`.
    fn address_through(&self, relay: &ScriptedRelay) -> Multiaddr {
        relay
            .circuit()
            .with(Protocol::P2p(*self.swarm.local_peer_id()))
    }
}

fn is_bad_expiry(error: &io::Error) -> bool {
    let mut cause = error.get_ref().map(|error| error as &(dyn Error + 'static));
    while let Some(error) = cause {
        if let Some(relay::outbound::hop::ProtocolViolation::InvalidReservationExpiration) =
            error.downcast_ref()
        {
            return true;
        }
        cause = error.source();
    }
    false
}

// ---- No peer stops the other side ----

/// Below the answer to a reservation and above each line of a protocol negotiation, which the peer
/// reads one by one.
const LESS_THAN_AN_ANSWER: u32 = 64;

fn short_reservations() -> relay::Limits {
    relay::Limits {
        reservation_duration: Duration::from_secs(1),
        ..wide_limits()
    }
}

#[tokio::test]
async fn a_peer_that_reads_its_renewal_after_the_reservation_ended_does_not_stop_the_relay() {
    let mut relay = Relay::start(short_reservations()).await;
    let address = relay.address.clone();
    let (mut slow, mut renewal) = relay
        .node
        .during(async {
            let mut slow =
                ScriptedPeer::dial_with_window(TARGET_KEY, &address, Some(LESS_THAN_AN_ANSWER))
                    .await;
            assert_eq!(slow.reserve().await, OK);
            let renewal = slow
                .ask(&relay::HOP_PROTOCOL_NAME, &reserve_request())
                .await;
            (slow, renewal)
        })
        .await;
    relay.until_reservation_ended().await;
    assert_eq!(relay.places.reservations(), 0);

    let (late, other) = relay
        .node
        .during(async {
            let _ = renewal.read_to_end(&mut Vec::new()).await;
            let mut other = ScriptedPeer::dial(SOURCE_KEY, &address).await;
            (slow.reserve().await, other.reserve().await)
        })
        .await;

    assert_eq!((late, other), (OK, OK));
}

/// The relay itself is late here: it hears of a renewal only after the reservation ended.
#[tokio::test]
async fn a_renewal_that_crosses_the_end_of_the_reservation_does_not_stop_the_relay() {
    let mut relay = Relay::start(short_reservations()).await;
    let mut target = relay.target().await;
    let mut renewal = relay
        .node
        .during(target.ask(&relay::HOP_PROTOCOL_NAME, &[]))
        .await;
    renewal.write_all(&reserve_request()).await.unwrap();
    // Nothing runs the relay here; its connections run on their own.
    time::sleep(Duration::from_millis(1_500)).await;

    let answer = relay.node.during(hop_status(&mut renewal)).await;
    assert_eq!(answer, OK);
    assert_eq!(relay.places.reservations(), 1);

    let again = relay.node.during(target.reserve()).await;
    assert_eq!(again, OK);
    assert_eq!(relay.places.reservations(), 1);
}

#[tokio::test]
async fn a_relay_that_answers_an_endless_reservation_does_not_stop_its_client() {
    let mut client = client_node(TARGET_KEY);
    let mut hostile = ScriptedRelay::start(RELAY_KEY).await;
    let mut honest = ScriptedRelay::start(SECOND_RELAY_KEY).await;
    let endless = reservation(u64::MAX, std::slice::from_ref(&hostile.address));

    let from_the_hostile = client.reserve_with(&mut hostile, endless).await;
    let answer = honest.honest_answer();
    let from_the_honest = client.reserve_with(&mut honest, answer).await;

    assert_eq!(from_the_hostile, Reserved::BadExpiry);
    assert!(
        matches!(from_the_honest, Reserved::At(_)),
        "{from_the_honest:?}"
    );
}

/// How a client takes a reservation that ends in `life` seconds.
async fn reservation_of(life: u64) -> Reserved {
    loop {
        let mut client = client_node(TARGET_KEY);
        let mut relay = ScriptedRelay::start(RELAY_KEY).await;
        let now = unix_now();
        let answer = reservation(now + life, std::slice::from_ref(&relay.address));
        let outcome = client.reserve_with(&mut relay, answer).await;
        // The client compares with its own clock: a new second in between changes the question.
        if unix_now() == now {
            return outcome;
        }
    }
}

#[tokio::test]
async fn a_client_takes_a_reservation_of_two_minutes_to_two_hours_and_no_other() {
    for life in [0, 60, 119, 7_201, 7_260] {
        assert_eq!(reservation_of(life).await, Reserved::BadExpiry, "{life} s");
    }
    for life in [120, 7_200] {
        let outcome = reservation_of(life).await;
        assert!(matches!(outcome, Reserved::At(_)), "{life} s: {outcome:?}");
    }
}

#[tokio::test]
async fn a_client_that_stopped_listening_during_a_renewal_goes_on() {
    let mut client = client_node(TARGET_KEY);
    let mut relay = ScriptedRelay::start(RELAY_KEY).await;
    let mut other = ScriptedRelay::start(SECOND_RELAY_KEY).await;
    let answer = relay.honest_answer();

    // A second listener on the same relay renews the reservation of the first.
    let first = client.swarm.listen_on(relay.circuit()).unwrap();
    let mut guest = client.during(relay.guest()).await;
    let mut request = client.during(guest.asked(&relay::HOP_PROTOCOL_NAME)).await;
    client.during(request.write_all(&answer)).await.unwrap();
    assert!(matches!(client.outcome(first).await, Reserved::At(_)));
    let second = client.swarm.listen_on(relay.circuit()).unwrap();
    let mut renewal = client.during(guest.asked(&relay::HOP_PROTOCOL_NAME)).await;

    for listener in [first, second] {
        assert!(client.swarm.remove_listener(listener));
    }
    client
        .until(|events| {
            let closed = events
                .iter()
                .filter(|event| matches!(event, SwarmEvent::ListenerClosed { .. }));
            (closed.count() == 2).then_some(())
        })
        .await;
    client
        .during(async {
            renewal.write_all(&answer).await.unwrap();
            until_the_reader_is_gone(&mut renewal).await;
        })
        .await;

    let third = client.swarm.listen_on(relay.circuit()).unwrap();
    let mut request = client.during(guest.asked(&relay::HOP_PROTOCOL_NAME)).await;
    client.during(request.write_all(&answer)).await.unwrap();
    assert!(matches!(client.outcome(third).await, Reserved::At(_)));
    let honest_answer = other.honest_answer();
    let elsewhere = client.reserve_with(&mut other, honest_answer).await;
    assert!(matches!(elsewhere, Reserved::At(_)), "{elsewhere:?}");
}

#[tokio::test]
async fn a_client_listens_on_its_own_circuit_address_and_on_none_that_the_relay_names() {
    let mut client = client_node(TARGET_KEY);
    let mut hostile = ScriptedRelay::start(RELAY_KEY).await;
    let mut honest = ScriptedRelay::start(SECOND_RELAY_KEY).await;
    let foreign: Vec<Multiaddr> = [7, 8, 9]
        .map(|host| format!("/ip4/203.0.113.{host}/tcp/4001").parse().unwrap())
        .into();
    let answer = reservation(unix_now() + 3_600, &foreign);

    client.reserve_with(&mut hostile, answer).await;
    // The addresses of the first answer are all told before those of a later one.
    let answer = honest.honest_answer();
    let told = client.reserve_with(&mut honest, answer).await;

    let own = [&hostile, &honest].map(|relay| client.address_through(relay));
    assert_eq!(told, Reserved::At(own.to_vec()));
}

// ---- Requests that nobody waits for ----

/// How long a test looks for something that must not happen.
const QUIET: Duration = Duration::from_millis(300);

fn first_connection<E>(events: &[SwarmEvent<E>]) -> Option<()> {
    let is_open = |event: &SwarmEvent<E>| matches!(event, SwarmEvent::ConnectionEstablished { .. });
    events.iter().any(is_open).then_some(())
}

impl Client {
    /// Whether this client dialed the relay itself, also a moment from now.
    async fn dials_the_relay(&mut self) -> bool {
        self.during(time::sleep(QUIET)).await;
        self.events.iter().any(|event| {
            matches!(event, SwarmEvent::Dialing { peer_id: Some(peer), .. } if *peer == peer_id(RELAY_KEY))
        })
    }

    /// Whether this client opens a stream to `relay`, now or a moment from now.
    async fn asks(&mut self, relay: &mut ScriptedPeer) -> bool {
        let protocol = relay::HOP_PROTOCOL_NAME;
        let stream = time::timeout(QUIET, relay.accept(&protocol));
        self.during(stream).await.is_ok()
    }
}

/// The relay library has not read the request when the listener is removed.
#[tokio::test]
async fn a_listener_that_is_removed_before_the_relay_was_asked_asks_nobody_and_dials_nobody() {
    let mut client = client_node(TARGET_KEY);
    let mut relay = ScriptedRelay::start(RELAY_KEY).await;

    let listener = client.swarm.listen_on(relay.circuit()).unwrap();
    assert!(client.swarm.remove_listener(listener));
    assert!(!client.dials_the_relay().await, "without a connection");

    client.swarm.dial(relay.address.clone()).unwrap();
    let mut guest = client.during(relay.guest()).await;
    client.until(first_connection).await;
    let listener = client.swarm.listen_on(relay.circuit()).unwrap();
    assert!(client.swarm.remove_listener(listener));
    assert!(!client.asks(&mut guest).await, "on the open connection");

    client.swarm.listen_on(relay.circuit()).unwrap();
    assert!(client.asks(&mut guest).await, "a listener that stays");
}

#[tokio::test]
async fn a_listener_that_is_removed_while_its_relay_is_dialed_asks_nobody() {
    let mut client = client_node(TARGET_KEY);
    let mut relay = ScriptedRelay::start(RELAY_KEY).await;
    let listener = client.swarm.listen_on(relay.circuit()).unwrap();
    client
        .until(|events| {
            let dials = |event: &SwarmEvent<_>| matches!(event, SwarmEvent::Dialing { .. });
            events.iter().any(dials).then_some(())
        })
        .await;

    assert!(client.swarm.remove_listener(listener));

    let mut guest = client.during(relay.guest()).await;
    assert!(!client.asks(&mut guest).await);
}

#[tokio::test]
async fn a_circuit_without_a_connection_to_its_relay_fails_and_dials_nobody() {
    let mut client = client_node(SOURCE_KEY);
    let relay = ScriptedRelay::start(RELAY_KEY).await;
    let target = relay.circuit().with(Protocol::P2p(peer_id(TARGET_KEY)));

    client.swarm.dial(target).unwrap();

    let failed = client.until(|events| {
        events.iter().find_map(|event| match event {
            SwarmEvent::OutgoingConnectionError { peer_id, .. } => Some(*peer_id),
            _ => None,
        })
    });
    assert_eq!(failed.await, Some(peer_id(TARGET_KEY)));
    assert!(!client.dials_the_relay().await);
}

/// The behaviour and the transport of a client without a swarm, which decides on its own when
/// it gives a dial up.
#[test]
fn a_circuit_that_was_given_up_before_its_request_was_read_opens_no_stream() {
    let (relay, target) = (peer_id(RELAY_KEY), peer_id(TARGET_KEY));
    let endpoint = ConnectedPoint::Dialer {
        address: loopback(),
        role_override: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let circuit = loopback()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(target));
    for given_up in [true, false] {
        let (mut transport, mut client) = relay::client::new(peer_id(SOURCE_KEY));
        client.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: relay,
            connection_id: ConnectionId::new_unchecked(1),
            endpoint: &endpoint,
            failed_addresses: &[],
            other_established: 0,
        }));
        let options = DialOpts {
            role: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut dial = transport.dial(circuit.clone(), options).unwrap();
        assert!(dial.as_mut().poll(&mut cx).is_pending());
        let kept = (!given_up).then_some(dial);

        let action = NetworkBehaviour::poll(&mut client, &mut cx);

        assert_eq!(action.is_pending(), given_up);
        drop(kept);
    }
}

// ---- The bytes of a circuit ----

const CAP: usize = 20_000;

/// What went through a circuit whose ends send this many bytes each and then close.
#[derive(Debug, PartialEq, Eq)]
struct Carried {
    to_target: usize,
    to_source: usize,
    failed: bool,
}

async fn carried(from_source: usize, from_target: usize) -> Carried {
    let mut relay = Relay::start(relay::Limits {
        max_circuit_bytes: CAP as u64,
        ..wide_limits()
    })
    .await;
    let mut circuit = relay.circuit().await;
    let (to_target, to_source) = relay
        .node
        .during(async {
            for (stream, length) in [
                (&mut circuit.source_stream, from_source),
                (&mut circuit.target_stream, from_target),
            ] {
                // A relay that stopped the circuit takes no more bytes.
                let _ = stream.write_all(&vec![0x5a; length]).await;
                let _ = stream.close().await;
            }
            (
                rest_of(&mut circuit.target_stream).await.len(),
                rest_of(&mut circuit.source_stream).await.len(),
            )
        })
        .await;
    let failed = relay.circuit_failed().await;
    assert_eq!(relay.relayed_bytes(), (to_target + to_source) as u64);
    Carried {
        to_target,
        to_source,
        failed,
    }
}

#[tokio::test]
async fn a_circuit_carries_exactly_its_cap_in_either_direction() {
    for (from_source, from_target) in [(CAP, 0), (0, CAP), (CAP / 4, 3 * CAP / 4)] {
        assert_eq!(
            carried(from_source, from_target).await,
            Carried {
                to_target: from_source,
                to_source: from_target,
                failed: false
            }
        );
    }
}

#[tokio::test]
async fn a_circuit_stops_before_the_first_byte_above_its_cap() {
    for (from_source, from_target) in [(CAP + 1, 0), (0, CAP + 1), (CAP / 4, 3 * CAP / 4 + 1)] {
        let carried = carried(from_source, from_target).await;
        assert!(carried.failed, "{carried:?}");
        assert_eq!(carried.to_target + carried.to_source, CAP, "{carried:?}");
    }
}

/// Runs a circuit whose ends send `source_head` with the request and `target_head` with the
/// answer, then `tail` each; returns what the target and the source read.
async fn exchange(
    relay: &mut Relay,
    (source, target): (&mut ScriptedPeer, &mut ScriptedPeer),
    (source_head, target_head): (&[u8], &[u8]),
    tail: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    relay
        .node
        .during(async {
            let request = [&connect_request(peer_id(TARGET_KEY)), source_head].concat();
            let mut source = source.ask(&relay::HOP_PROTOCOL_NAME, &request).await;
            let mut target = target.asked(&relay::STOP_PROTOCOL_NAME).await;
            let answer = [&stop_answer(OK), target_head].concat();
            target.write_all(&answer).await.unwrap();
            assert_eq!(hop_status(&mut source).await, OK);
            for stream in [&mut source, &mut target] {
                let _ = stream.write_all(tail).await;
                let _ = stream.close().await;
            }
            (rest_of(&mut target).await, rest_of(&mut source).await)
        })
        .await
}

#[tokio::test]
async fn the_counter_has_every_byte_of_every_circuit_once() {
    let mut relay = Relay::start(wide_limits()).await;
    let mut target = relay.target().await;
    let mut source = relay.source().await;
    let heads: (&[u8], &[u8]) = (b"with the request ", b"with the answer ");

    for circuits in 1..=2 {
        let read = exchange(&mut relay, (&mut source, &mut target), heads, b"later").await;

        assert_eq!(read.0, b"with the request later");
        assert_eq!(read.1, b"with the answer later");
        let bytes = (read.0.len() + read.1.len()) as u64;
        assert_eq!(relay.relayed_bytes(), circuits * bytes);
    }
}

#[tokio::test]
async fn bytes_that_come_with_the_request_are_inside_the_cap() {
    let mut relay = Relay::start(relay::Limits {
        max_circuit_bytes: 100,
        ..wide_limits()
    })
    .await;
    let mut target = relay.target().await;
    let mut source = relay.source().await;

    let heads: (&[u8], &[u8]) = (&[1; 150], &[]);
    let read = exchange(&mut relay, (&mut source, &mut target), heads, &[]).await;

    assert_eq!(read, (vec![1; 100], Vec::new()));
    assert_eq!(relay.relayed_bytes(), 100);
}

#[tokio::test]
async fn a_full_counter_stays_full() {
    let mut relay = Relay::start(wide_limits()).await;
    relay.relayed_bytes.store(u64::MAX - 1, Ordering::SeqCst);
    let mut target = relay.target().await;
    let mut source = relay.source().await;

    exchange(&mut relay, (&mut source, &mut target), (&[], &[]), b"tail").await;

    assert_eq!(relay.relayed_bytes(), u64::MAX);
}

#[test]
fn a_relay_without_a_byte_cap_or_with_an_endless_duration_is_refused() {
    let refused = |limits| {
        relay::Config::new(limits, Places::new(0), Arc::default())
            .err()
            .map(|error| format!("{error:?}"))
    };
    let longest = Duration::from_secs(u32::MAX.into());
    let too_long = longest + Duration::from_secs(1);

    let mut limits = wide_limits();
    assert_eq!(refused(limits), None);
    limits.max_circuit_bytes = 0;
    assert_eq!(refused(limits).as_deref(), Some("NoByteCap"));
    limits = wide_limits();
    limits.max_circuit_duration = longest;
    assert_eq!(refused(limits), None);
    limits.max_circuit_duration = too_long;
    assert_eq!(refused(limits).as_deref(), Some("DurationTooLong"));
    limits = wide_limits();
    limits.reservation_duration = too_long;
    assert_eq!(refused(limits).as_deref(), Some("DurationTooLong"));
}

// ---- The node gives out the places ----

#[tokio::test]
async fn a_full_relay_renews_a_reservation_and_refuses_a_new_one() {
    let mut relay = Relay::with_places(wide_limits(), Places::new(1)).await;
    let mut target = relay.target().await;
    let mut other = relay.source().await;

    let refused = relay.node.during(other.reserve()).await;
    let renewed = relay.node.during(target.reserve()).await;

    assert_eq!((refused, renewed), (RESOURCE_LIMIT_EXCEEDED, OK));
    assert_eq!(relay.places.reservations(), 1);
}

#[tokio::test]
async fn the_node_is_asked_for_each_place_with_the_connection_and_the_address_it_came_from() {
    let mut relay = Relay::start(wide_limits()).await;
    let mut circuit = relay.circuit().await;
    relay.node.during(circuit.target.reserve()).await;

    let connection_of = |peer| {
        relay
            .node
            .events
            .iter()
            .find_map(|event| match event {
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    endpoint,
                    ..
                } if *peer_id == peer => {
                    Some((*connection_id, endpoint.get_remote_address().clone()))
                }
                _ => None,
            })
            .unwrap()
    };
    let (source, target) = (peer_id(SOURCE_KEY), peer_id(TARGET_KEY));
    let reservation = |renewal| {
        let (connection, address) = connection_of(target);
        Asked::Reservation {
            peer: target,
            connection,
            address,
            renewal,
        }
    };
    let (connection, address) = connection_of(source);
    let circuit = Asked::Circuit {
        source,
        connection,
        address,
        target,
    };
    assert_eq!(
        *relay.places.asked.lock().unwrap(),
        [reservation(false), circuit, reservation(true)]
    );
}

#[tokio::test]
async fn a_reservation_gives_its_place_back_when_the_peer_leaves() {
    let mut relay = Relay::start(wide_limits()).await;
    let target = relay.target().await;
    assert_eq!(relay.places.reservations(), 1);

    drop(target);

    relay.until_reservations(0).await;
}

#[tokio::test]
async fn a_peer_that_never_reads_the_answer_holds_a_place_for_the_life_of_a_reservation() {
    let mut relay = Relay::start(short_reservations()).await;
    let address = relay.address.clone();
    let _unread = relay
        .node
        .during(async {
            let mut slow =
                ScriptedPeer::dial_with_window(TARGET_KEY, &address, Some(LESS_THAN_AN_ANSWER))
                    .await;
            let answer = slow
                .ask(&relay::HOP_PROTOCOL_NAME, &reserve_request())
                .await;
            (slow, answer)
        })
        .await;
    relay.until_reservations(1).await;
    let given = Instant::now();

    relay.until_reservations(0).await;

    assert!(given.elapsed() < short_reservations().reservation_duration + GRACE);
}

#[tokio::test]
async fn a_reservation_whose_answer_fails_gives_its_place_back() {
    let mut relay = Relay::start(wide_limits()).await;
    let (mut peer, unread) = relay.peer_with_an_unread_answer().await;

    drop(unread);
    relay.until_reservations(0).await;

    // The connection is open: only the reservation ended.
    assert_eq!(relay.node.during(peer.reserve()).await, OK);
}

/// The relay hears of the second request first and then that the first answer was read.
#[tokio::test]
async fn an_answer_that_is_read_late_reports_no_reservation_that_was_replaced() {
    let mut relay = Relay::start(wide_limits()).await;
    let (mut peer, mut unread) = relay.peer_with_an_unread_answer().await;

    // Nothing runs the relay here; its connections run on their own.
    let mut second = within(peer.ask(&relay::HOP_PROTOCOL_NAME, &reserve_request())).await;
    assert_eq!(within(hop_status(&mut unread)).await, OK);
    time::sleep(Duration::from_millis(200)).await;

    assert_eq!(relay.node.during(hop_status(&mut second)).await, OK);
    let first_report = relay
        .node
        .until(|events| {
            events.iter().find_map(|event| match event {
                SwarmEvent::Behaviour(relay::Event::ReservationReqAccepted { renewed, .. }) => {
                    Some(*renewed)
                }
                _ => None,
            })
        })
        .await;
    assert!(first_report, "the replaced reservation was reported");
}

/// The relay hears of the second request first and of the failed answer to the first one after it.
#[tokio::test]
async fn an_answer_that_fails_late_does_not_take_the_place_of_the_next_reservation() {
    let mut relay = Relay::start(short_reservations()).await;
    let (mut peer, unread) = relay.peer_with_an_unread_answer().await;

    // Nothing runs the relay here; its connections run on their own.
    let mut second = within(peer.ask(&relay::HOP_PROTOCOL_NAME, &reserve_request())).await;
    drop(unread);
    time::sleep(Duration::from_millis(200)).await;

    let answer = relay.node.during(hop_status(&mut second)).await;
    let given = Instant::now();
    assert_eq!((answer, relay.places.reservations()), (OK, 1));

    relay.until_reservations(0).await;
    let held = given.elapsed();
    let life = short_reservations().reservation_duration;
    assert!(
        held > life / 2 && held < life + GRACE,
        "the place was held for {held:?}"
    );
}

#[tokio::test]
async fn a_circuit_gives_its_place_back_when_both_ends_closed_it() {
    let mut relay = Relay::start(wide_limits()).await;
    let mut circuit = relay.circuit().await;
    assert_eq!(relay.places.circuits(), 1);

    relay
        .node
        .during(async {
            circuit.source_stream.close().await.unwrap();
            circuit.target_stream.close().await.unwrap();
        })
        .await;

    relay.until_circuits(0).await;
}

#[tokio::test]
async fn a_circuit_gives_its_place_back_when_the_source_leaves() {
    let mut relay = Relay::start(wide_limits()).await;
    let circuit = relay.circuit().await;
    assert_eq!(relay.places.circuits(), 1);

    drop((circuit.source, circuit.source_stream));

    relay.until_circuits(0).await;
}

#[tokio::test]
async fn a_circuit_gives_its_place_back_when_the_target_leaves() {
    let mut relay = Relay::start(wide_limits()).await;
    let circuit = relay.circuit().await;
    assert_eq!(relay.places.circuits(), 1);

    drop((circuit.target, circuit.target_stream));

    relay.until_circuits(0).await;
}

#[tokio::test]
async fn a_circuit_that_never_began_gives_its_place_back() {
    let mut relay = Relay::start(wide_limits()).await;
    let mut source = relay.source().await;
    let request = connect_request(peer_id(TARGET_KEY));

    let mut stream = relay
        .node
        .during(source.ask(&relay::HOP_PROTOCOL_NAME, &request))
        .await;
    let status = relay.node.during(hop_status(&mut stream)).await;
    assert_eq!(status, NO_RESERVATION);
    relay.until_circuits(0).await;

    let mut target = relay.target().await;
    let mut stream = relay
        .node
        .during(source.ask(&relay::HOP_PROTOCOL_NAME, &request))
        .await;
    let status = relay
        .node
        .during(async {
            let mut offer = target.asked(&relay::STOP_PROTOCOL_NAME).await;
            let answer = stop_answer(PERMISSION_DENIED);
            offer.write_all(&answer).await.unwrap();
            hop_status(&mut stream).await
        })
        .await;
    assert_eq!(status, PERMISSION_DENIED);
    relay.until_circuits(0).await;

    let _stream = relay
        .node
        .during(source.ask(&relay::HOP_PROTOCOL_NAME, &request))
        .await;
    relay.until_circuits(1).await;
    drop(target);
    relay.until_circuits(0).await;
}

/// The circuits that one connection can have waiting for the answer of its target.
const WAITING_CIRCUITS: usize = 10;

#[tokio::test]
async fn a_circuit_that_finds_its_target_full_is_refused_and_gives_its_place_back() {
    let mut relay = Relay::start(wide_limits()).await;
    let mut target = relay.target().await;
    let mut source = relay.source().await;
    let request = connect_request(peer_id(TARGET_KEY));

    let (mut offers, _waiting, status) = relay
        .node
        .during(async {
            let (mut offers, mut waiting) = (Vec::new(), Vec::new());
            for _ in 0..WAITING_CIRCUITS {
                waiting.push(source.ask(&relay::HOP_PROTOCOL_NAME, &request).await);
                offers.push(target.asked(&relay::STOP_PROTOCOL_NAME).await);
            }
            let mut last = source.ask(&relay::HOP_PROTOCOL_NAME, &request).await;
            let _ = target.accept(&relay::STOP_PROTOCOL_NAME).await;
            (offers, waiting, hop_status(&mut last).await)
        })
        .await;

    assert_eq!(status, RESOURCE_LIMIT_EXCEEDED);
    relay.until_circuits(WAITING_CIRCUITS).await;

    relay
        .node
        .during(async {
            for offer in &mut offers {
                let answer = stop_answer(PERMISSION_DENIED);
                offer.write_all(&answer).await.unwrap();
            }
        })
        .await;
    relay.until_circuits(0).await;
}

// ---- One clock for each circuit ----

const CIRCUIT_LIFE: Duration = Duration::from_secs(2);
const GRACE: Duration = Duration::from_secs(1);

async fn relay_with_short_circuits() -> Relay {
    Relay::start(relay::Limits {
        max_circuit_duration: CIRCUIT_LIFE,
        ..wide_limits()
    })
    .await
}

/// The place of the one circuit, asked for at `asked`, is free when its time is over.
async fn assert_free_in_time(relay: &mut Relay, asked: Instant) {
    relay.until_circuits(0).await;
    let held = asked.elapsed();
    assert!(
        held > CIRCUIT_LIFE / 2 && held < CIRCUIT_LIFE + GRACE,
        "the place was held for {held:?}"
    );
}

#[tokio::test]
async fn a_target_that_does_not_even_accept_the_stream_holds_a_place_for_the_life_of_a_circuit() {
    let mut relay = relay_with_short_circuits().await;
    let _target = relay.target().await;
    let mut source = relay.source().await;

    let asked = Instant::now();
    let request = connect_request(peer_id(TARGET_KEY));
    let _stream = relay
        .node
        .during(source.ask(&relay::HOP_PROTOCOL_NAME, &request))
        .await;
    relay.until_circuits(1).await;

    assert_free_in_time(&mut relay, asked).await;
}

#[tokio::test]
async fn a_target_that_never_answers_holds_a_place_for_the_life_of_a_circuit() {
    let mut relay = relay_with_short_circuits().await;
    let mut target = relay.target().await;
    let mut source = relay.source().await;

    let asked = Instant::now();
    let request = connect_request(peer_id(TARGET_KEY));
    let _streams = relay
        .node
        .during(async {
            let stream = source.ask(&relay::HOP_PROTOCOL_NAME, &request).await;
            (stream, target.asked(&relay::STOP_PROTOCOL_NAME).await)
        })
        .await;
    assert_eq!(relay.places.circuits(), 1);

    assert_free_in_time(&mut relay, asked).await;
}

/// Below the 6 bytes that tell a source that its circuit is refused, and the 14 that it is open.
const LESS_THAN_A_STATUS: u32 = 4;
/// Above both, and below [`FIRST_BYTES`].
const A_STATUS_AND_NO_MORE: u32 = 20;
const FIRST_BYTES: [u8; 100] = [7; 100];

/// A source with this window asks for a circuit and reads nothing; the target sends `answer`.
async fn place_of_a_source_that_does_not_read(window: u32, answer: &[u8]) {
    let mut relay = relay_with_short_circuits().await;
    let address = relay.address.clone();
    let mut target = relay.target().await;
    let mut source = relay
        .node
        .during(ScriptedPeer::dial_with_window(
            SOURCE_KEY,
            &address,
            Some(window),
        ))
        .await;

    let asked = Instant::now();
    let request = connect_request(peer_id(TARGET_KEY));
    let _streams = relay
        .node
        .during(async {
            let stream = source.ask(&relay::HOP_PROTOCOL_NAME, &request).await;
            let mut offer = target.asked(&relay::STOP_PROTOCOL_NAME).await;
            offer.write_all(answer).await.unwrap();
            (stream, offer)
        })
        .await;
    assert_eq!(relay.places.circuits(), 1);

    assert_free_in_time(&mut relay, asked).await;
}

#[tokio::test]
async fn a_source_that_never_reads_the_answer_holds_a_place_for_the_life_of_a_circuit() {
    place_of_a_source_that_does_not_read(LESS_THAN_A_STATUS, &stop_answer(OK)).await;
}

#[tokio::test]
async fn a_source_that_never_reads_the_refusal_holds_a_place_for_the_life_of_a_circuit() {
    let refusal = stop_answer(PERMISSION_DENIED);
    place_of_a_source_that_does_not_read(LESS_THAN_A_STATUS, &refusal).await;
}

#[tokio::test]
async fn a_source_that_never_reads_the_first_bytes_holds_a_place_for_the_life_of_a_circuit() {
    let answer = [stop_answer(OK), FIRST_BYTES.to_vec()].concat();
    place_of_a_source_that_does_not_read(A_STATUS_AND_NO_MORE, &answer).await;
}

#[tokio::test]
async fn the_time_that_the_target_took_to_answer_is_part_of_the_life_of_a_circuit() {
    let mut relay = relay_with_short_circuits().await;
    let mut target = relay.target().await;
    let mut source = relay.source().await;

    let asked = Instant::now();
    let request = connect_request(peer_id(TARGET_KEY));
    let _streams = relay
        .node
        .during(async {
            let mut stream = source.ask(&relay::HOP_PROTOCOL_NAME, &request).await;
            let mut offer = target.asked(&relay::STOP_PROTOCOL_NAME).await;
            time::sleep(CIRCUIT_LIFE * 3 / 4).await;
            offer.write_all(&stop_answer(OK)).await.unwrap();
            assert_eq!(hop_status(&mut stream).await, OK);
            (stream, offer)
        })
        .await;

    assert_free_in_time(&mut relay, asked).await;
}

// ---- Two honest clients ----

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct PingClient {
    client: relay::client::Behaviour,
    ping: ping::Behaviour,
}

fn ping_client(role: u8) -> Node<PingClient> {
    Node::new(
        SwarmBuilder::with_existing_identity(keypair(role))
            .with_tokio()
            .with_quic()
            .with_relay_client(tls::Config::new, yamux::Config::default)
            .unwrap()
            .with_behaviour(|_, client| PingClient {
                client,
                ping: ping::Behaviour::default(),
            })
            .unwrap()
            .build(),
    )
}

#[tokio::test]
async fn two_clients_reach_each_other_through_the_relay() {
    let mut relay = Relay::start(wide_limits()).await;
    let mut target = ping_client(TARGET_KEY);
    let mut source = ping_client(SOURCE_KEY);
    let through_the_relay = relay
        .address
        .clone()
        .with(Protocol::P2p(peer_id(RELAY_KEY)))
        .with(Protocol::P2pCircuit);
    let to_the_relay = relay.address.clone();
    target.swarm.listen_on(through_the_relay).unwrap();

    let round_trip = |events: &[SwarmEvent<PingClientEvent>]| {
        events.iter().find_map(|event| match event {
            SwarmEvent::Behaviour(PingClientEvent::Ping(ping::Event {
                peer,
                result: Ok(_),
                ..
            })) if *peer == peer_id(TARGET_KEY) => Some(()),
            _ => None,
        })
    };
    relay
        .node
        .during(async {
            let address = target.until(first_listen_address).await;
            // A circuit runs over a connection that is there already.
            source.swarm.dial(to_the_relay).unwrap();
            source.until(first_connection).await;
            source.swarm.dial(address).unwrap();
            target.during(source.until(round_trip)).await;
        })
        .await;

    assert!(relay.relayed_bytes() > 0);
}
