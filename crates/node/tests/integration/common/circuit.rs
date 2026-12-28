// SPDX-License-Identifier: AGPL-3.0-only
//! The two ends of a connection through a relay that does whatever a test wants: a relay
//! with no limit of its own, a node that listens at it, and a peer that calls the node and
//! speaks the transport by hand over the circuit.

use std::{
    future::{Ready, ready},
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId, SwarmBuilder, Transport, TransportError,
    core::{
        Endpoint,
        muxing::{StreamMuxerBox, SubstreamBox},
        transport::{DialOpts, ListenerId, PortUse, TransportEvent},
        upgrade::Version,
    },
    futures::StreamExt as _,
    identify,
    multiaddr::Protocol,
    relay,
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent},
    tcp, tls, yamux,
};
use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};
use pigeon_net::{blocks::protocol as blocks_protocol, relayed::CircuitLimits};
use pigeon_node::{
    config::Config,
    node::{SwarmRelay, SwarmTimeouts},
    node_proof::{GateEvent, NodeProofGate},
};
use tokio::{
    sync::{mpsc::UnboundedReceiver, watch},
    task::JoinHandle,
};

use super::{
    WAIT,
    client_swarm::relay_swarm,
    fixture::next_node_identity,
    proof_peer::FastKey,
    raw_streams::RawClient,
    relay_peer::{OK, RelayPeer},
};

/// Longer than any test runs, and inside what a node accepts from a relay.
const RESERVATION: Duration = Duration::from_mins(60);

/// A relay that gives every circuit a place, and reservations or not.
#[derive(Default)]
pub struct NoLimits {
    refuses: bool,
    asked: Arc<AtomicUsize>,
}

impl relay::Admission for NoLimits {
    fn admit_reservation(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        _: &Multiaddr,
        _: bool,
    ) -> Option<relay::Permit> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        (!self.refuses).then(|| relay::Permit::new(()))
    }

    fn admit_circuit(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        _: &Multiaddr,
        _: PeerId,
    ) -> Option<relay::Permit> {
        Some(relay::Permit::new(()))
    }
}

#[derive(NetworkBehaviour)]
struct Relaying {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
}

/// A running relay that keeps no limit, on `127.<host>.0.1`.
pub struct FreeRelay {
    /// Its listen address with its peer id.
    pub address: Multiaddr,
    /// Its peer id.
    pub id: PeerId,
    asked: Arc<AtomicUsize>,
    running: JoinHandle<()>,
}

impl Drop for FreeRelay {
    fn drop(&mut self) {
        self.running.abort();
    }
}

impl FreeRelay {
    /// The relay with `key`, which grants every reservation or `refuses` them all.
    pub async fn start(host: u8, key: &FastKey, refuses: bool) -> Self {
        let floor = PowDifficulty::FLOOR;
        let own = verify_node_proof(&key.public, &key.floor_proof(), floor).unwrap();
        let policy = Config::try_parse_from(["pigeon-node"])
            .unwrap()
            .node_proof_policy()
            .unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let admission = NoLimits {
            refuses,
            asked: Arc::clone(&asked),
        };
        let limits = relay::Limits {
            reservation_duration: RESERVATION,
            max_circuit_duration: RESERVATION,
            max_circuit_bytes: u64::MAX,
        };
        let config = relay::Config::new(limits, admission, Arc::new(AtomicU64::new(0))).unwrap();
        let mut swarm = SwarmBuilder::with_existing_identity(key.keypair())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                tls::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| {
                let behaviours = Relaying {
                    relay: relay::Behaviour::new(key.public().to_peer_id(), config),
                    identify: identify::Behaviour::new(
                        identify::Config::new_with_signed_peer_record("/pigeon/0".to_owned(), key),
                    ),
                };
                NodeProofGate::new(behaviours, policy, own)
            })
            .unwrap()
            .with_swarm_config(|config| config.with_idle_connection_timeout(RESERVATION))
            .build();
        swarm.add_external_address("/ip4/203.0.114.7/tcp/4001".parse().unwrap());
        let listen = format!("/ip4/127.{host}.0.1/tcp/0");
        swarm.listen_on(listen.parse().unwrap()).unwrap();
        let id = *swarm.local_peer_id();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address.with(Protocol::P2p(id));
            }
        };
        let running = tokio::spawn(async move {
            loop {
                swarm.select_next_some().await;
            }
        });
        Self {
            address,
            id,
            asked,
            running,
        }
    }

    /// How many requests for a reservation came in, renewals included.
    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

/// What a [`Guest`] saw so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Connections through the relay that finished their security handshake.
    pub circuits: usize,
    /// Of these, the ones that ended.
    pub ended: usize,
    /// Direct connections that ended.
    pub direct_ended: usize,
}

/// The swarm of a node that listens at a relay, running.
pub struct Guest {
    /// The peer id of the node.
    pub id: PeerId,
    /// The address at which it takes direct connections.
    pub address: Multiaddr,
    /// The bytes of its connections through relays, as the node counts them.
    pub relayed_bytes: Arc<AtomicU64>,
    seen: watch::Receiver<Seen>,
    running: JoinHandle<()>,
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.running.abort();
    }
}

impl Guest {
    /// A node that holds a reservation at `relay`, with `circuits` as the limits of one
    /// connection through it. It offers the block protocol as a node with objects does.
    pub async fn at(relay: &FreeRelay, circuits: CircuitLimits) -> Self {
        let identity = next_node_identity();
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        let relayed_bytes = Arc::new(AtomicU64::new(0));
        let timeouts = SwarmTimeouts {
            request: config.request_timeout(),
            idle_connection: RESERVATION,
        };
        let mut swarm = relay_swarm(
            &identity,
            timeouts,
            config.gate_config().unwrap(),
            config.streams_per_connection_cap(),
            SwarmRelay {
                server: None,
                circuits,
                relayed_bytes: Arc::clone(&relayed_bytes),
                ..SwarmRelay::default()
            },
        );
        swarm
            .behaviour_mut()
            .inner_mut()
            .bulk
            .offer(blocks_protocol());
        swarm.dial(relay.address.clone()).unwrap();
        let circuit = relay.address.clone().with(Protocol::P2pCircuit);
        tokio::time::timeout(WAIT, async {
            loop {
                match swarm.select_next_some().await {
                    // The relay takes a request only from a node that proved itself.
                    SwarmEvent::Behaviour(GateEvent::NodeVerified { .. }) => {
                        swarm.listen_on(circuit.clone()).unwrap();
                    }
                    SwarmEvent::NewListenAddr { .. } => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("the relay gave no reservation");
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await
                && !address.iter().any(|part| part == Protocol::P2pCircuit)
            {
                break address.with(Protocol::P2p(identity.peer_id()));
            }
        };
        let (reports, seen) = watch::channel(Seen::default());
        let running = tokio::spawn(async move {
            loop {
                let event = swarm.select_next_some().await;
                reports.send_modify(|seen| match &event {
                    SwarmEvent::ConnectionEstablished { endpoint, .. } => {
                        seen.circuits += usize::from(endpoint.is_relayed());
                    }
                    SwarmEvent::ConnectionClosed { endpoint, .. } if endpoint.is_relayed() => {
                        seen.ended += 1;
                    }
                    SwarmEvent::ConnectionClosed { .. } => seen.direct_ended += 1,
                    _ => {}
                });
            }
        });
        Self {
            id: identity.peer_id(),
            address,
            relayed_bytes,
            seen,
            running,
        }
    }

    /// What the node saw so far.
    pub fn seen(&self) -> Seen {
        *self.seen.borrow()
    }

    /// The bytes that the node counted.
    pub fn counted(&self) -> u64 {
        self.relayed_bytes.load(Ordering::SeqCst)
    }

    /// Waits until the node saw what `reached` wants, at most `within`.
    pub async fn sees(&self, within: Duration, reached: impl Fn(&Seen) -> bool) -> bool {
        let mut seen = self.seen.clone();
        let waiting = seen.wait_for(|seen| reached(seen));
        tokio::time::timeout(within, waiting).await.is_ok()
    }
}

/// A transport whose only connection is a circuit that is open already.
struct OneStream(Option<SubstreamBox>);

impl Transport for OneStream {
    type Output = SubstreamBox;
    type Error = io::Error;
    type ListenerUpgrade = Ready<io::Result<SubstreamBox>>;
    type Dial = Ready<io::Result<SubstreamBox>>;

    fn listen_on(
        &mut self,
        _: ListenerId,
        address: Multiaddr,
    ) -> Result<(), TransportError<io::Error>> {
        Err(TransportError::MultiaddrNotSupported(address))
    }

    fn remove_listener(&mut self, _: ListenerId) -> bool {
        false
    }

    fn dial(
        &mut self,
        address: Multiaddr,
        _: DialOpts,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        let stream = self.0.take();
        let stream = stream.ok_or(TransportError::MultiaddrNotSupported(address))?;
        Ok(ready(Ok(stream)))
    }

    fn poll(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, io::Error>> {
        Poll::Pending
    }
}

/// The connection of `key` over `stream`, an open way to a node, in `role` of its handshakes,
/// with no limit on the streams that it opens, and the streams that the node opens on it.
/// `None` when a handshake fails.
pub async fn connect_as(
    stream: SubstreamBox,
    key: &FastKey,
    role: Endpoint,
) -> Option<(RawClient, UnboundedReceiver<SubstreamBox>)> {
    let mut transport = OneStream(Some(stream))
        .upgrade(Version::V1Lazy)
        .authenticate(tls::Config::new(&key.keypair()).unwrap())
        .multiplex(yamux::Config::default())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed();
    let options = DialOpts {
        role,
        port_use: PortUse::New,
    };
    let dial = transport.dial(Multiaddr::empty(), options).unwrap();
    let connected = tokio::time::timeout(WAIT, dial).await;
    let (_, muxer) = connected.expect("neither taken nor refused").ok()?;
    Some(RawClient::over(transport, muxer))
}

/// A connection to a node over `circuit`, as `key` and with no limit on the streams that it
/// opens. `None` when the node took no handshake.
pub async fn connect_over(circuit: SubstreamBox, key: &FastKey) -> Option<RawClient> {
    let connected = connect_as(circuit, key, Endpoint::Dialer).await;
    connected.map(|(client, _)| client)
}

/// The stream of a new circuit from `caller` to `target`; `None` when `target` did not take
/// it, which the relay tells the caller.
pub async fn circuit(caller: &RelayPeer, target: PeerId) -> Option<SubstreamBox> {
    let (status, stream) = tokio::time::timeout(WAIT, caller.call(target))
        .await
        .expect("the relay did not answer")
        .unwrap();
    (status == OK).then_some(stream)
}
