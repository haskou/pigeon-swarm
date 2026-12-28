// SPDX-License-Identifier: AGPL-3.0-only
//! One receiver and its senders over real TLS and `yamux` on the memory
//! transport. The swarms run inside the test task, so the harness knows when
//! nothing is left to do, and no time passes until a test moves the clock.

use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, Transport as _,
    core::{transport::MemoryTransport, upgrade::Version},
    futures::{AsyncReadExt as _, AsyncWriteExt as _, StreamExt as _},
    identity::Keypair,
    swarm::{self, ConnectionId, SwarmEvent},
    tls,
};

use super::{
    super::{BulkBehaviour, BulkEvent, BulkLimits, BulkStream, OpenFailure, RelayPlaces},
    PROTOCOL, limits,
};
use crate::transport::{transport_stream_limit, yamux_config};

/// Rounds without rest after which a network is taken to spin for ever.
const MOST_ROUNDS: usize = 100_000;

/// Streams on one network after which a test is taken to open them for ever.
const MOST_STREAMS: usize = 1000;

/// The settings of one end.
#[derive(Clone)]
pub(crate) struct Setup {
    limits: BulkLimits,
    /// `--max-streams-per-connection`, which sets the transport stream limit.
    cap: usize,
    protocol: StreamProtocol,
    /// Whether a stream without a place is told so at once.
    prompt: bool,
}

impl Setup {
    /// An end of `per_connection` and `in_all` places under a cap of `cap`.
    pub(crate) fn new(per_connection: usize, in_all: usize, cap: usize) -> Self {
        Self {
            limits: limits(per_connection, in_all, cap),
            cap,
            protocol: PROTOCOL,
            prompt: false,
        }
    }

    /// A sender with as many places as its cap.
    pub(crate) fn sender(places: usize) -> Self {
        Self::new(places, 512, places)
    }

    /// The same end, serving another protocol.
    pub(crate) fn serving(self, protocol: StreamProtocol) -> Self {
        Self { protocol, ..self }
    }

    /// The same end, which tells a stream at once when it has no place for it.
    pub(crate) fn telling_when_full(self) -> Self {
        Self {
            prompt: true,
            ..self
        }
    }

    fn behaviour(&self) -> BulkBehaviour {
        let behaviour = BulkBehaviour::new(vec![self.protocol.clone()], self.limits);
        if self.prompt {
            behaviour.telling_when_full(self.protocol.clone())
        } else {
            behaviour
        }
    }

    fn swarm(&self, seed: u8) -> Swarm<BulkBehaviour> {
        let keypair = Keypair::ed25519_from_bytes([seed; 32]).unwrap();
        let stream_limit = transport_stream_limit(self.cap);
        let transport = MemoryTransport::default()
            .upgrade(Version::V1Lazy)
            .authenticate(tls::Config::new(&keypair).unwrap())
            .multiplex(yamux_config(stream_limit))
            .boxed();
        Swarm::new(
            transport,
            self.behaviour(),
            keypair.public().to_peer_id(),
            swarm::Config::without_executor()
                .with_idle_connection_timeout(Duration::from_secs(3600))
                .with_max_negotiating_inbound_streams(stream_limit),
        )
    }
}

/// One swarm and what it reported.
struct End {
    swarm: Swarm<BulkBehaviour>,
    address: Option<Multiaddr>,
    connections: Vec<(PeerId, ConnectionId)>,
    closed: usize,
    inbound: VecDeque<BulkStream>,
    /// The streams that only wait to be refused.
    full: Vec<BulkStream>,
    opened: VecDeque<BulkStream>,
    failures: Vec<OpenFailure>,
}

impl End {
    fn new(setup: &Setup, seed: u8) -> Self {
        Self {
            swarm: setup.swarm(seed),
            address: None,
            connections: Vec::new(),
            closed: 0,
            inbound: VecDeque::new(),
            full: Vec::new(),
            opened: VecDeque::new(),
            failures: Vec::new(),
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) {
        while let Poll::Ready(Some(event)) = self.swarm.poll_next_unpin(cx) {
            match event {
                SwarmEvent::NewListenAddr { address, .. } => self.address = Some(address),
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    ..
                } => self.connections.push((peer_id, connection_id)),
                SwarmEvent::ConnectionClosed { .. } => self.closed += 1,
                SwarmEvent::Behaviour(BulkEvent::Inbound(stream)) => self.inbound.push_back(stream),
                SwarmEvent::Behaviour(BulkEvent::Full(stream)) => self.full.push(stream),
                SwarmEvent::Behaviour(BulkEvent::Opened(stream)) => self.opened.push_back(stream),
                SwarmEvent::Behaviour(BulkEvent::OpenFailed { failure, .. }) => {
                    self.failures.push(failure);
                }
                _ => {}
            }
        }
    }
}

/// Remembers that something asked to be polled again.
#[derive(Default)]
struct Bell(AtomicBool);

impl Bell {
    fn silence(&self) {
        self.0.store(false, Ordering::Release);
    }

    fn rang(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

/// A receiver with one connection from each sender.
pub(crate) struct Network {
    receiver: End,
    senders: Vec<End>,
    bell: Arc<Bell>,
    /// The streams that were asked for so far.
    asked: usize,
}

impl Network {
    pub(crate) async fn connect(receiver: &Setup, senders: &[Setup]) -> Self {
        let mut network = Self {
            receiver: End::new(receiver, 1),
            senders: (2..)
                .zip(senders)
                .map(|(seed, setup)| End::new(setup, seed))
                .collect(),
            bell: Arc::default(),
            asked: 0,
        };
        network
            .receiver
            .swarm
            .listen_on("/memory/0".parse().unwrap())
            .unwrap();
        network.settle().await;
        let address = network.receiver.address.clone().expect("a listen address");
        for sender in &mut network.senders {
            sender.swarm.dial(address.clone()).unwrap();
        }
        network.settle().await;
        assert_eq!(network.receiver.connections.len(), senders.len());
        network
    }

    /// Runs every swarm, and `future` with them, until the future ends or
    /// nothing can go on before the clock moves (`None`).
    pub(crate) async fn drive<F: Future>(&mut self, future: F) -> Option<F::Output> {
        let mut future = pin!(future);
        let waker = Waker::from(Arc::clone(&self.bell));
        for _ in 0..MOST_ROUNDS {
            self.bell.silence();
            let mut cx = Context::from_waker(&waker);
            if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
                return Some(output);
            }
            self.receiver.poll(&mut cx);
            for sender in &mut self.senders {
                sender.poll(&mut cx);
            }
            // Gives the timers their turn; the paused clock does not move.
            tokio::task::yield_now().await;
            if !self.bell.rang() {
                return None;
            }
        }
        panic!("the network does not come to rest");
    }

    /// Runs every swarm until nothing is left to do at this time.
    pub(crate) async fn settle(&mut self) {
        let rest = self.drive(std::future::pending::<()>()).await;
        assert!(rest.is_none());
    }

    /// Moves the clock, then lets everything that is due happen.
    pub(crate) async fn advance(&mut self, time: Duration) {
        tokio::time::advance(time).await;
        self.settle().await;
    }

    /// The sender asks for `count` streams, and the network comes to rest.
    pub(crate) async fn open(&mut self, sender: usize, count: usize) {
        self.asked += count;
        assert!(self.asked <= MOST_STREAMS, "streams without an end");
        let end = &mut self.senders[sender];
        let (peer, connection) = end.connections[0];
        for _ in 0..count {
            end.swarm
                .behaviour_mut()
                .open_stream(peer, connection, PROTOCOL);
        }
        self.settle().await;
    }

    /// The sender asks for one stream, gets it, and gives it out.
    pub(crate) async fn open_one(&mut self, sender: usize) -> BulkStream {
        self.open(sender, 1).await;
        self.senders[sender]
            .opened
            .pop_back()
            .expect("an opened stream")
    }

    /// The sender takes places of its connection for a relay.
    pub(crate) fn take_for_relay(&self, sender: usize, places: usize) -> Option<RelayPlaces> {
        let end = &self.senders[sender];
        let (_, connection) = end.connections[0];
        end.swarm.behaviour().take_for_relay(connection, places)
    }

    /// The streams the sender opened since the last call.
    pub(crate) fn take_opened(&mut self, sender: usize) -> Vec<BulkStream> {
        self.senders[sender].opened.drain(..).collect()
    }

    /// The refusals and failures the sender saw since the last call.
    pub(crate) fn take_failures(&mut self, sender: usize) -> Vec<OpenFailure> {
        std::mem::take(&mut self.senders[sender].failures)
    }

    /// The streams the receiver accepted since the last call.
    pub(crate) fn take_accepted(&mut self) -> Vec<BulkStream> {
        self.receiver.inbound.drain(..).collect()
    }

    /// The streams the receiver has no place for, since the last call.
    pub(crate) fn take_full(&mut self) -> Vec<BulkStream> {
        std::mem::take(&mut self.receiver.full)
    }

    /// The connection of a sender, as the receiver names it.
    pub(crate) fn connection_of(&self, sender: usize) -> ConnectionId {
        let peer = self.senders[sender].swarm.local_peer_id();
        self.receiver
            .connections
            .iter()
            .find(|(of, _)| of == peer)
            .map(|(_, connection)| *connection)
            .expect("a connection from the sender")
    }

    /// The streams that the receiver counts for one sender.
    pub(crate) fn held(&self, sender: usize) -> usize {
        let connection = self.connection_of(sender);
        self.receiver.swarm.behaviour().held(connection)
    }

    /// The accepted streams that the receiver counts in all.
    pub(crate) fn held_in_all(&self) -> usize {
        self.receiver.swarm.behaviour().held_in_all()
    }

    /// The receiver ends the connection of a sender.
    pub(crate) async fn disconnect_by_receiver(&mut self, sender: usize) {
        let connection = self.connection_of(sender);
        assert!(self.receiver.swarm.close_connection(connection));
        self.settle().await;
    }

    /// Ends the connection of a sender, which closes it.
    pub(crate) async fn disconnect(&mut self, sender: usize) {
        let end = &mut self.senders[sender];
        let (_, connection) = end.connections[0];
        assert!(end.swarm.close_connection(connection));
        self.settle().await;
    }

    /// The connections that ended, counted at both of their ends.
    pub(crate) fn closed(&self) -> usize {
        self.receiver.closed + self.senders.iter().map(|end| end.closed).sum::<usize>()
    }

    /// Reads one byte, as far as that goes at this time.
    pub(crate) async fn read(&mut self, stream: &mut BulkStream) -> Read {
        let mut byte = [0; 1];
        match self.drive(stream.read(&mut byte)).await {
            None => Read::Open,
            Some(Ok(1)) => Read::Byte(byte[0]),
            Some(Ok(_) | Err(_)) => Read::Ended,
        }
    }
}

/// What a read of one byte finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    /// Nothing yet: the stream is open.
    Open,
    /// This byte.
    Byte(u8),
    /// The stream ended.
    Ended,
}

/// Writes `bytes` to a stream that stays open.
pub(crate) async fn send(stream: &mut BulkStream, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

/// Writes a whole body, then reads the whole answer.
pub(crate) async fn ask(mut stream: BulkStream, body: Vec<u8>) -> io::Result<Vec<u8>> {
    stream.write_all(&body).await?;
    stream.close().await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    Ok(answer)
}

/// Reads a whole body and answers with the same bytes.
pub(crate) async fn answer(mut stream: BulkStream) -> io::Result<()> {
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await?;
    stream.progress();
    stream.write_all(&body).await?;
    stream.close().await
}
