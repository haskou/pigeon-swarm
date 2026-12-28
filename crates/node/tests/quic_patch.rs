// SPDX-License-Identifier: AGPL-3.0-only
//! The settings that the vendored `libp2p-quic` 0.14.0 adds (`vendor/libp2p-quic`,
//! `PIGEON-PATCH.md`), each on real QUIC handshakes over loopback: Retry for unvalidated
//! sources, `max_incoming`, the congestion controller, the greasing of the fixed bit, and the
//! expected `PeerId` of a dial (ADR 0003 F10, F11 and section 3.3.1, E2). Each setting also has
//! the test that leaving it alone keeps the behaviour of the release.
//!
//! What a source sends and gets is read on the wire: the form, type and fixed bits of a QUIC
//! packet are never encrypted (RFC 9000 section 17, RFC 9001 section 5.4.1). A [`Relay`] stands
//! between two transports; a "source that never echoes the token" is a socket that sends the
//! first datagram of a real dial once. No test waits for something not to happen: a version
//! negotiation answer ([`until_the_listener_read_everything`]) or a later source marks the end.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    fmt::Debug,
    future::poll_fn,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    core::{
        Endpoint, Transport,
        multiaddr::Protocol,
        muxing::StreamMuxer,
        transport::{DialOpts, ListenerId, PortUse, TransportEvent},
    },
    futures::{AsyncWriteExt, FutureExt, StreamExt},
    identity::Keypair,
    quic::{self, CongestionController},
    swarm::{self, DialError, SwarmEvent, dummy},
};
use tokio::{net::UdpSocket, task::JoinHandle, time};

/// The longest any exchange of this file may take; a handshake ends well before it.
const WAIT_LIMIT: Duration = Duration::from_secs(30);
/// The handshake limit of the test transports, above the 5 s of the release: a busy machine
/// must not turn a handshake into a timeout.
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(20);
/// The largest UDP payload.
const DATAGRAM_LIMIT: usize = 65_535;
/// The smallest datagram a server answers (RFC 9000 section 14.1).
const SMALLEST_INITIAL: usize = 1_200;

const LISTENER_KEY: u8 = 1;
const DIALER_KEY: u8 = 2;
const OTHER_KEY: u8 = 3;

type QuicTransport = quic::tokio::Transport;
type Handshake = Result<(PeerId, quic::Connection), quic::Error>;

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

fn transport(role: u8, settings: impl FnOnce(&mut quic::Config)) -> QuicTransport {
    let mut config = quic::Config::new(&keypair(role));
    config.handshake_timeout = HANDSHAKE_LIMIT;
    settings(&mut config);
    QuicTransport::new(config)
}

/// Every setting as the release has it.
fn as_released(_: &mut quic::Config) {}

fn quic_address(address: SocketAddr) -> Multiaddr {
    format!("/ip4/{}/udp/{}/quic-v1", address.ip(), address.port())
        .parse()
        .unwrap()
}

fn socket_address(address: &Multiaddr) -> SocketAddr {
    let mut parts = address.iter();
    match (parts.next(), parts.next()) {
        (Some(Protocol::Ip4(ip)), Some(Protocol::Udp(port))) => SocketAddr::from((ip, port)),
        _ => panic!("no IPv4 UDP address: {address}"),
    }
}

/// A transport that listens on a free loopback port.
struct Listener {
    transport: QuicTransport,
    address: SocketAddr,
}

impl Listener {
    async fn start(role: u8, settings: impl FnOnce(&mut quic::Config)) -> Self {
        let mut transport = transport(role, settings);
        transport
            .listen_on(
                ListenerId::next(),
                "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
            )
            .unwrap();
        let event = within(poll_fn(|cx| Pin::new(&mut transport).poll(cx))).await;
        let TransportEvent::NewAddress { listen_addr, .. } = event else {
            panic!("the listener did not start: {event:?}");
        };
        Self {
            transport,
            address: socket_address(&listen_addr),
        }
    }

    /// The next connection attempt that got past `accept()`: its source and its handshake.
    async fn accepted(&mut self) -> (SocketAddr, quic::Connecting) {
        let event = poll_fn(|cx| Pin::new(&mut self.transport).poll(cx)).await;
        let TransportEvent::Incoming {
            upgrade,
            send_back_addr,
            ..
        } = event
        else {
            panic!("not a connection attempt: {event:?}");
        };
        (socket_address(&send_back_addr), upgrade)
    }

    async fn handshake(&mut self) -> Handshake {
        self.accepted().await.1.await
    }
}

fn dial(
    transport: &mut QuicTransport,
    address: Multiaddr,
) -> impl Future<Output = Handshake> + Send + use<> {
    let options = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    transport.dial(address, options).unwrap()
}

/// Both ends of one dial, driven until each has its result.
async fn connect(
    dialer: &mut QuicTransport,
    listener: &mut Listener,
    address: Multiaddr,
) -> (Handshake, Handshake) {
    let dialled = dial(dialer, address);
    within(async { tokio::join!(dialled, listener.handshake()) }).await
}

/// The peer that a handshake ended with, or its error, without the connection.
fn peer(handshake: &Handshake) -> Result<PeerId, &quic::Error> {
    handshake.as_ref().map(|(peer, _)| *peer)
}

/// What the unencrypted bits of the first packet of a datagram say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketKind {
    VersionNegotiation,
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    Short,
}

#[derive(Debug, Clone, Copy)]
struct Datagram {
    kind: PacketKind,
    fixed_bit: bool,
    length: usize,
}

impl Datagram {
    fn read(bytes: &[u8]) -> Self {
        let kind = match (bytes[0] & 0x80, bytes.get(1..5), bytes[0] & 0x30) {
            (0, _, _) => PacketKind::Short,
            (_, Some([0, 0, 0, 0]), _) => PacketKind::VersionNegotiation,
            (_, _, 0x00) => PacketKind::Initial,
            (_, _, 0x10) => PacketKind::ZeroRtt,
            (_, _, 0x20) => PacketKind::Handshake,
            (_, _, _) => PacketKind::Retry,
        };
        Self {
            kind,
            fixed_bit: bytes[0] & 0x40 != 0,
            length: bytes.len(),
        }
    }
}

async fn loopback_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

/// The first datagram of a real dial that nothing answers: an Initial with a connection id and
/// a client hello of its own.
async fn first_datagram_of_a_dial() -> Vec<u8> {
    let silent = loopback_socket().await;
    let address = quic_address(silent.local_addr().unwrap());
    let dialled = tokio::spawn(dial(&mut transport(DIALER_KEY, as_released), address));
    let mut bytes = vec![0_u8; DATAGRAM_LIMIT];
    let (length, _) = within(silent.recv_from(&mut bytes)).await.unwrap();
    dialled.abort();
    bytes.truncate(length);
    assert_eq!(Datagram::read(&bytes).kind, PacketKind::Initial);
    bytes
}

/// Returns when the listener has read every datagram that was sent to it before the call. The
/// probe has a version that no endpoint speaks; the endpoint answers it from its receive loop,
/// in order, and whether or not anything polls the listener.
async fn until_the_listener_read_everything(listener: SocketAddr) {
    let mut probe = vec![0_u8; SMALLEST_INITIAL];
    // Long header, version 0x0a1a2a3a, then two connection ids of eight zero bytes.
    probe[..6].copy_from_slice(&[0xc0, 0x0a, 0x1a, 0x2a, 0x3a, 8]);
    probe[14] = 8;
    let socket = loopback_socket().await;
    socket.send_to(&probe, listener).await.unwrap();
    let mut answer = [0_u8; SMALLEST_INITIAL];
    let length = within(socket.recv(&mut answer)).await.unwrap();
    assert_eq!(
        Datagram::read(&answer[..length]).kind,
        PacketKind::VersionNegotiation
    );
}

/// A UDP relay between one dialer and one listener. It forwards every datagram unchanged, notes
/// each one, and can stop the way back to the dialer.
struct Relay {
    address: SocketAddr,
    to_listener: Arc<Mutex<Vec<Datagram>>>,
    to_dialer: Arc<Mutex<Vec<Datagram>>>,
    way_back_is_cut: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Relay {
    async fn start(listener: SocketAddr) -> Self {
        let front = loopback_socket().await;
        let back = loopback_socket().await;
        back.connect(listener).await.unwrap();
        let address = front.local_addr().unwrap();
        let to_listener = Arc::new(Mutex::new(Vec::new()));
        let to_dialer = Arc::new(Mutex::new(Vec::new()));
        let way_back_is_cut = Arc::new(AtomicBool::new(false));

        let (forth_log, back_log) = (Arc::clone(&to_listener), Arc::clone(&to_dialer));
        let cut = Arc::clone(&way_back_is_cut);
        let task = tokio::spawn(async move {
            let mut from_dialer = vec![0_u8; DATAGRAM_LIMIT];
            let mut from_listener = vec![0_u8; DATAGRAM_LIMIT];
            let mut dialer = None;
            loop {
                tokio::select! {
                    Ok((length, source)) = front.recv_from(&mut from_dialer) => {
                        dialer = Some(source);
                        let bytes = &from_dialer[..length];
                        forth_log.lock().unwrap().push(Datagram::read(bytes));
                        let _ = back.send(bytes).await;
                    }
                    Ok(length) = back.recv(&mut from_listener) => {
                        let bytes = &from_listener[..length];
                        back_log.lock().unwrap().push(Datagram::read(bytes));
                        if let (Some(dialer), false) = (dialer, cut.load(Ordering::Relaxed)) {
                            let _ = front.send_to(bytes, dialer).await;
                        }
                    }
                    else => return,
                }
            }
        });
        Self {
            address,
            to_listener,
            to_dialer,
            way_back_is_cut,
            task,
        }
    }

    fn first_answer(&self) -> PacketKind {
        self.to_dialer.lock().unwrap()[0].kind
    }

    /// Polls `measured` over the datagrams from the dialer until `enough` accepts its value or
    /// `limit` has passed, and returns the last value.
    async fn measure<T>(
        &self,
        limit: Duration,
        measured: impl Fn(&[Datagram]) -> T,
        enough: impl Fn(&T) -> bool,
    ) -> T {
        let end = time::Instant::now() + limit;
        loop {
            let value = measured(&self.to_listener.lock().unwrap());
            if enough(&value) || time::Instant::now() >= end {
                return value;
            }
            time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Opens a stream on `connection` and hands `length` bytes to it. The bytes wait in the send
/// buffer, so this ends before the network took them.
async fn send_on_a_stream(connection: &mut quic::Connection, length: usize) -> quic::Stream {
    let opened = poll_fn(|cx| Pin::new(&mut *connection).poll_outbound(cx));
    let mut stream = within(opened).await.unwrap();
    within(stream.write_all(&vec![0x5a; length])).await.unwrap();
    stream
}

// ---- Retry for unvalidated sources (ADR 0003 section 3.3.1, E2) ----

fn retry(config: &mut quic::Config) {
    config.retry_unvalidated_sources = true;
}

/// What a source that sends one Initial and nothing else gets out of a listener.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The listener ran `accept()`: the ECDHE and the signature are paid.
    Accepted,
    Answered(PacketKind),
}

#[tokio::test]
async fn with_retry_a_source_that_never_echoes_the_token_gets_a_retry_and_no_accept() {
    let mut listener = Listener::start(LISTENER_KEY, retry).await;
    let silent = loopback_socket().await;
    let initial = first_datagram_of_a_dial().await;
    silent.send_to(&initial, listener.address).await.unwrap();

    let mut answer = vec![0_u8; DATAGRAM_LIMIT];
    let outcome = within(async {
        tokio::select! {
            biased;
            _ = listener.accepted() => Outcome::Accepted,
            length = silent.recv(&mut answer) => {
                Outcome::Answered(Datagram::read(&answer[..length.unwrap()]).kind)
            }
        }
    })
    .await;
    assert_eq!(outcome, Outcome::Answered(PacketKind::Retry));

    // The listener reports attempts in order: the first it accepts is the later, honest one.
    let address = quic_address(listener.address);
    let (dialled, accepted) = connect(
        &mut transport(DIALER_KEY, as_released),
        &mut listener,
        address,
    )
    .await;
    assert_eq!(peer(&accepted).unwrap(), peer_id(DIALER_KEY));
    assert_eq!(peer(&dialled).unwrap(), peer_id(LISTENER_KEY));
    let more = silent.try_recv(&mut answer).map_err(|error| error.kind());
    assert_eq!(
        more,
        Err(std::io::ErrorKind::WouldBlock),
        "one Initial got more than one answer"
    );
}

#[tokio::test]
async fn with_retry_a_client_that_echoes_the_token_connects() {
    let mut listener = Listener::start(LISTENER_KEY, retry).await;
    let relay = Relay::start(listener.address).await;

    let address = quic_address(relay.address);
    let (dialled, accepted) = connect(
        &mut transport(DIALER_KEY, as_released),
        &mut listener,
        address,
    )
    .await;

    assert_eq!(peer(&dialled).unwrap(), peer_id(LISTENER_KEY));
    assert_eq!(peer(&accepted).unwrap(), peer_id(DIALER_KEY));
    assert_eq!(relay.first_answer(), PacketKind::Retry);
}

#[tokio::test]
async fn without_the_setting_a_listener_sends_no_retry() {
    let mut listener = Listener::start(LISTENER_KEY, as_released).await;
    let relay = Relay::start(listener.address).await;

    let address = quic_address(relay.address);
    let (dialled, accepted) = connect(
        &mut transport(DIALER_KEY, as_released),
        &mut listener,
        address,
    )
    .await;

    assert_eq!(peer(&dialled).unwrap(), peer_id(LISTENER_KEY));
    assert_eq!(peer(&accepted).unwrap(), peer_id(DIALER_KEY));
    assert_eq!(relay.first_answer(), PacketKind::Initial);
}

/// The most sources that one poll of the listener may answer with a Retry: the bound of the
/// receive loop of `quinn` (`IO_LOOP_BOUND`), for the same reason. The node polls every
/// transport in one task, so a listener that answers a flood until its queue is empty stops
/// them all.
const RETRIES_PER_POLL: usize = 160;

/// Spoofed attempts for the test below. `quinn` reads only the header before a Retry, and a
/// header under another connection id passes one time in four, so about 500 reach the queue.
const SPOOFED_ATTEMPTS: u32 = 2_000;
/// Datagrams that fit the receive buffer of a socket at its default size.
const ATTEMPTS_PER_BATCH: usize = 40;

#[tokio::test]
async fn a_queue_of_unvalidated_sources_is_answered_in_bounded_polls() {
    let mut listener = Listener::start(LISTENER_KEY, retry).await;
    let source = loopback_socket().await;
    let mut initial = first_datagram_of_a_dial().await;
    let attempts: Vec<u32> = (0..SPOOFED_ATTEMPTS).collect();
    for batch in attempts.chunks(ATTEMPTS_PER_BATCH) {
        for attempt in batch {
            // Bytes 6 to 9 begin the destination connection id: each attempt has its own.
            initial[6..10].copy_from_slice(&attempt.to_be_bytes());
            source.send_to(&initial, listener.address).await.unwrap();
        }
        until_the_listener_read_everything(listener.address).await;
    }

    let mut answered = Vec::new();
    loop {
        let event = poll_fn(|cx| Pin::new(&mut listener.transport).poll(cx)).now_or_never();
        assert!(event.is_none(), "a source got past the Retry: {event:?}");
        until_the_listener_read_everything(listener.address).await;
        let mut answers = 0;
        let mut answer = [0_u8; SMALLEST_INITIAL];
        while let Ok(length) = source.try_recv(&mut answer) {
            assert_eq!(Datagram::read(&answer[..length]).kind, PacketKind::Retry);
            answers += 1;
        }
        if answers == 0 {
            break;
        }
        answered.push(answers);
    }

    assert!(
        answered.iter().sum::<usize>() > 2 * RETRIES_PER_POLL,
        "the queue was too short to show a bound: {answered:?}"
    );
    assert!(
        answered.iter().all(|answers| *answers <= RETRIES_PER_POLL),
        "one poll answered too many sources: {answered:?}"
    );
}

/// A listener that stops at its bound leaves attempts in the queue that wake nobody, so it asks
/// for its next poll itself; without that it would answer nobody until another Initial came.
#[tokio::test]
async fn a_listener_that_stopped_at_its_bound_goes_on_with_no_new_attempt() {
    let mut listener = Listener::start(LISTENER_KEY, retry).await;
    let source = loopback_socket().await;
    let mut initial = first_datagram_of_a_dial().await;
    let attempts: Vec<u32> = (0..SPOOFED_ATTEMPTS).collect();
    for batch in attempts.chunks(ATTEMPTS_PER_BATCH) {
        for attempt in batch {
            initial[6..10].copy_from_slice(&attempt.to_be_bytes());
            source.send_to(&initial, listener.address).await.unwrap();
        }
        until_the_listener_read_everything(listener.address).await;
    }

    let more_than_one_poll_answers = async {
        let mut answer = [0_u8; SMALLEST_INITIAL];
        for _ in 0..=RETRIES_PER_POLL {
            source.recv(&mut answer).await.unwrap();
        }
    };
    within(async {
        tokio::select! {
            (source, _) = listener.accepted() => panic!("{source} got past the Retry"),
            () = more_than_one_poll_answers => {}
        }
    })
    .await;
}

// ---- The expected PeerId of a dial (ADR 0003 F11) ----

/// Whether a handshake was refused by one of its ends, and did not just run out of time.
fn failed_in_the_handshake<T: Debug>(handshake: &Result<T, &quic::Error>) -> bool {
    matches!(handshake, Err(quic::Error::Connection(_)))
}

#[tokio::test]
async fn a_dial_that_expects_another_peer_fails_in_the_handshake_and_shows_no_identity() {
    let mut listener = Listener::start(LISTENER_KEY, as_released).await;
    let address = quic_address(listener.address).with(Protocol::P2p(peer_id(OTHER_KEY)));

    let (dialled, accepted) = connect(
        &mut transport(DIALER_KEY, as_released),
        &mut listener,
        address,
    )
    .await;

    // Read together, so a failure shows both ends. The result of the listener is the only thing
    // that carries the PeerId of the dialer.
    let ends = (peer(&dialled), peer(&accepted));
    assert!(
        failed_in_the_handshake(&ends.0) && failed_in_the_handshake(&ends.1),
        "dialer and listener ended with {ends:?}"
    );
}

#[tokio::test]
async fn a_dial_that_expects_the_peer_that_answers_connects_under_its_own_identity() {
    let mut listener = Listener::start(LISTENER_KEY, as_released).await;
    let address = quic_address(listener.address).with(Protocol::P2p(peer_id(LISTENER_KEY)));

    let (dialled, accepted) = connect(
        &mut transport(DIALER_KEY, as_released),
        &mut listener,
        address,
    )
    .await;

    assert_eq!(peer(&dialled).unwrap(), peer_id(LISTENER_KEY));
    assert_eq!(peer(&accepted).unwrap(), peer_id(DIALER_KEY));
}

#[tokio::test]
async fn the_expected_peer_belongs_to_its_own_dial_only() {
    let mut dialer = transport(DIALER_KEY, as_released);
    let mut first = Listener::start(LISTENER_KEY, as_released).await;
    let mut second = Listener::start(OTHER_KEY, as_released).await;
    let first_address = quic_address(first.address).with(Protocol::P2p(peer_id(LISTENER_KEY)));
    let unnamed = quic_address(second.address);
    let wrong = unnamed.clone().with(Protocol::P2p(peer_id(LISTENER_KEY)));

    let (named, _) = connect(&mut dialer, &mut first, first_address).await;
    assert_eq!(peer(&named).unwrap(), peer_id(LISTENER_KEY));

    // An address without `/p2p` takes whoever answers, as in the release.
    let (dialled, accepted) = connect(&mut dialer, &mut second, unnamed).await;
    assert_eq!(peer(&dialled).unwrap(), peer_id(OTHER_KEY));
    assert_eq!(peer(&accepted).unwrap(), peer_id(DIALER_KEY));

    let (dialled, accepted) = connect(&mut dialer, &mut second, wrong).await;
    let ends = (peer(&dialled), peer(&accepted));
    assert!(
        failed_in_the_handshake(&ends.0) && failed_in_the_handshake(&ends.1),
        "dialer and listener ended with {ends:?}"
    );
}

fn quic_swarm(role: u8) -> Swarm<dummy::Behaviour> {
    SwarmBuilder::with_existing_identity(keypair(role))
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| dummy::Behaviour)
        .unwrap()
        .build()
}

/// How a dial ended for one swarm, as far as this file tells the ends apart.
#[derive(Debug, PartialEq, Eq)]
enum SwarmEnd {
    /// A connection was up, or the swarm compared the identities after the handshake.
    HandshakeDone,
    /// The transport reported the failure, so the handshake did not end.
    HandshakeFailed,
}

async fn swarm_end(swarm: &mut Swarm<dummy::Behaviour>) -> SwarmEnd {
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::ConnectionEstablished { .. }
            | SwarmEvent::OutgoingConnectionError {
                error: DialError::WrongPeerId { .. },
                ..
            } => return SwarmEnd::HandshakeDone,
            SwarmEvent::OutgoingConnectionError {
                error: DialError::Transport(_),
                ..
            }
            | SwarmEvent::IncomingConnectionError { .. } => return SwarmEnd::HandshakeFailed,
            _ => {}
        }
    }
}

/// The swarm puts the peer it dials into the address, so a swarm needs no setting for this.
#[tokio::test]
async fn a_swarm_that_dials_a_peer_stops_at_another_one_before_the_handshake_ends() {
    let mut listener = quic_swarm(LISTENER_KEY);
    listener
        .listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
        .unwrap();
    let address = within(async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = listener.select_next_some().await {
                return address;
            }
        }
    })
    .await;
    let mut dialer = quic_swarm(DIALER_KEY);
    dialer
        .dial(
            swarm::dial_opts::DialOpts::peer_id(peer_id(OTHER_KEY))
                .addresses(vec![address])
                .build(),
        )
        .unwrap();

    let ends =
        within(async { tokio::join!(swarm_end(&mut dialer), swarm_end(&mut listener)) }).await;

    assert_eq!(
        ends,
        (SwarmEnd::HandshakeFailed, SwarmEnd::HandshakeFailed),
        "dialer and listener"
    );
}

/// ADR 0031 section 5.5 item 3: after the build the holder has the one copy of the identity
/// key. Every field of the transport is in its derived `Debug` text, a kept `Keypair` too.
#[tokio::test]
async fn a_built_transport_keeps_no_identity_key() {
    let shown_key = format!("{:?}", keypair(DIALER_KEY));
    assert!(shown_key.contains("Keypair"), "the text of a key changed");

    let shown = format!("{:?}", transport(DIALER_KEY, as_released));

    assert!(
        !shown.contains("Keypair"),
        "the transport keeps an identity key"
    );
}

// ---- max_incoming (ADR 0003 section 3.3.1, E3) ----

/// Sends the first datagram of three dials, from a source each, to a listener that nothing
/// polls, then lets it accept two attempts, sends a fourth dial and lets it accept one more.
/// Returns which source each accepted attempt came from.
async fn accepted_of_three_waiting_attempts(max_incoming: Option<usize>) -> Vec<Option<usize>> {
    let mut listener = Listener::start(LISTENER_KEY, |config| {
        config.max_incoming = max_incoming;
    })
    .await;
    let mut sources = Vec::new();
    for _ in 0..4 {
        sources.push((loopback_socket().await, first_datagram_of_a_dial().await));
    }
    let addresses: Vec<_> = sources
        .iter()
        .map(|(socket, _)| socket.local_addr().unwrap())
        .collect();

    for (socket, initial) in &sources[..3] {
        socket.send_to(initial, listener.address).await.unwrap();
    }
    until_the_listener_read_everything(listener.address).await;
    let mut accepted = Vec::new();
    for attempt in 0..3 {
        if attempt == 2 {
            let (socket, initial) = &sources[3];
            socket.send_to(initial, listener.address).await.unwrap();
        }
        let (source, _handshake) = within(listener.accepted()).await;
        accepted.push(addresses.iter().position(|address| *address == source));
    }
    accepted
}

#[tokio::test]
async fn an_attempt_beyond_max_incoming_never_reaches_accept() {
    let accepted = accepted_of_three_waiting_attempts(Some(2)).await;

    assert_eq!(accepted, [Some(0), Some(1), Some(3)]);
}

#[tokio::test]
async fn without_the_setting_the_same_attempts_all_wait_for_accept() {
    let accepted = accepted_of_three_waiting_attempts(None).await;

    assert_eq!(accepted, [Some(0), Some(1), Some(2)]);
}

// ---- The congestion controller ----

/// Between the first window of the two controllers of `quinn`: 12 000 bytes for Cubic, 240 000
/// for BBR. The probes that Cubic sends while no acknowledgement comes stay below it.
const BETWEEN_THE_FIRST_WINDOWS: usize = 60_000;

/// The bytes that a dialer sends after its handshake while no acknowledgement reaches it: the
/// window of the controller that runs on the connection.
async fn bytes_sent_unacknowledged(controller: CongestionController) -> usize {
    let mut listener = Listener::start(LISTENER_KEY, as_released).await;
    let relay = Relay::start(listener.address).await;
    let mut dialer = transport(DIALER_KEY, |config| {
        config.congestion_controller = controller;
    });
    let (dialled, accepted) =
        connect(&mut dialer, &mut listener, quic_address(relay.address)).await;
    let (_, mut connection) = dialled.unwrap();
    let _accepted = accepted.unwrap();

    relay.way_back_is_cut.store(true, Ordering::Relaxed);
    let before = relay.to_listener.lock().unwrap().len();
    let _stream = send_on_a_stream(&mut connection, 4 * BETWEEN_THE_FIRST_WINDOWS).await;
    relay
        .measure(
            Duration::from_secs(1),
            |sent| sent[before..].iter().map(|datagram| datagram.length).sum(),
            |bytes: &usize| *bytes > BETWEEN_THE_FIRST_WINDOWS,
        )
        .await
}

#[tokio::test]
async fn the_bbr_setting_is_the_controller_of_the_connection() {
    let sent = bytes_sent_unacknowledged(CongestionController::Bbr).await;

    assert!(
        sent > BETWEEN_THE_FIRST_WINDOWS,
        "the connection sent {sent} bytes, the window of Cubic"
    );
}

#[tokio::test]
async fn cubic_stays_the_controller_unless_it_is_set() {
    let default = quic::Config::new(&keypair(DIALER_KEY)).congestion_controller;
    assert_eq!(default, CongestionController::Cubic);

    let sent = bytes_sent_unacknowledged(default).await;

    assert!(
        (1..=BETWEEN_THE_FIRST_WINDOWS).contains(&sent),
        "the connection sent {sent} bytes, more than the window of Cubic"
    );
}

/// A dial that names its peer has a configuration of its own, and the settings are in it too.
#[tokio::test]
async fn a_dial_that_names_its_peer_keeps_the_settings_of_the_transport() {
    let mut listener = Listener::start(LISTENER_KEY, as_released).await;
    let relay = Relay::start(listener.address).await;
    let mut dialer = transport(DIALER_KEY, |config| {
        config.congestion_controller = CongestionController::Bbr;
    });
    let address = quic_address(relay.address).with(Protocol::P2p(peer_id(LISTENER_KEY)));
    let (dialled, accepted) = connect(&mut dialer, &mut listener, address).await;
    let (_, mut connection) = dialled.unwrap();
    let _accepted = accepted.unwrap();

    relay.way_back_is_cut.store(true, Ordering::Relaxed);
    let before = relay.to_listener.lock().unwrap().len();
    let _stream = send_on_a_stream(&mut connection, 4 * BETWEEN_THE_FIRST_WINDOWS).await;
    let sent = relay
        .measure(
            WAIT_LIMIT,
            |sent| sent[before..].iter().map(|datagram| datagram.length).sum(),
            |bytes: &usize| *bytes > BETWEEN_THE_FIRST_WINDOWS,
        )
        .await;

    assert!(
        sent > BETWEEN_THE_FIRST_WINDOWS,
        "the connection sent {sent} bytes, the window of Cubic"
    );
}

// ---- The greasing of the fixed bit ----

/// Packets in which a peer that may grease leaves the bit set every time once in 2^64 runs.
const GREASE_SAMPLE: usize = 64;

/// How many of the packets that a dialer sends after its handshake have the fixed bit cleared,
/// with the setting on the listener: an endpoint greases only towards a peer that allows it.
async fn cleared_fixed_bits(grease_quic_bit: Option<bool>) -> usize {
    let mut listener = Listener::start(LISTENER_KEY, |config| {
        config.grease_quic_bit = grease_quic_bit;
    })
    .await;
    let relay = Relay::start(listener.address).await;
    let (dialled, accepted) = connect(
        &mut transport(DIALER_KEY, as_released),
        &mut listener,
        quic_address(relay.address),
    )
    .await;
    let (_, mut connection) = dialled.unwrap();
    let _accepted = accepted.unwrap();

    let before = relay.to_listener.lock().unwrap().len();
    let _stream = send_on_a_stream(&mut connection, 200_000).await;
    let (sent, cleared) = relay
        .measure(
            WAIT_LIMIT,
            |sent| {
                let sent = &sent[before..];
                let cleared = sent.iter().filter(|datagram| !datagram.fixed_bit).count();
                (sent.len(), cleared)
            },
            |(sent, _)| *sent >= GREASE_SAMPLE,
        )
        .await;
    assert!(
        sent >= GREASE_SAMPLE,
        "only {sent} datagrams left the dialer"
    );
    cleared
}

#[tokio::test]
async fn with_greasing_off_no_peer_clears_the_fixed_bit() {
    assert_eq!(cleared_fixed_bits(Some(false)).await, 0);
}

#[tokio::test]
async fn without_the_setting_peers_grease_the_fixed_bit() {
    assert_ne!(cleared_fixed_bits(None).await, 0);
}

// ---- The defaults ----

#[test]
fn every_setting_starts_as_the_release_has_it() {
    let config = quic::Config::new(&keypair(DIALER_KEY));

    assert_eq!(config.congestion_controller, CongestionController::Cubic);
    assert!(!config.retry_unvalidated_sources);
    assert_eq!(config.max_incoming, None);
    assert_eq!(config.grease_quic_bit, None);
}
