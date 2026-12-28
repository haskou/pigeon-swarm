// SPDX-License-Identifier: AGPL-3.0-only
//! A node in a [`Network`] of routers: the connection gate, the proof of work and hole
//! punching of the product over TLS and `yamux`, and nothing else. The network is a model,
//! the rest is what a node runs.

use std::time::{Duration, Instant};

use libp2p::{
    Multiaddr, PeerId, Swarm, Transport as _,
    core::{muxing::StreamMuxerBox, transport::ListenerId, upgrade::Version},
    futures::StreamExt as _,
    swarm::{
        self, FromSwarm, NetworkBehaviour, NewExternalAddrCandidate, NewListenAddr, SwarmEvent,
        dial_opts::DialOpts,
    },
    tls, yamux,
};
use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};
use pigeon_net::dial_filter::DialPolicy;
use pigeon_node::{
    config::NodeProofPolicy,
    connection_gate::{ConnectionGate, ConnectionPath},
    node_proof::{GateEvent, NodeProofGate},
    punch::{PunchEnded, PunchRules, Punching},
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

use super::{
    proof_peer::FastKey,
    routers::{Network, Router, Wires, behind_the_relay},
    small_gate,
};

/// How long a connection of these nodes has for its proof.
pub const PROOF_DEADLINE: Duration = Duration::from_secs(2);
/// The longest that a test waits for anything.
pub const PATIENCE: Duration = Duration::from_secs(10);
/// So that no connection ends because it is idle.
const NEVER_IDLE: Duration = Duration::from_secs(600);

#[derive(NetworkBehaviour)]
struct Parts {
    gate: ConnectionGate,
    punch: Punching,
}

/// Something that happened at a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saw {
    Opened(ConnectionPath),
    Proved(ConnectionPath),
    Closed(ConnectionPath),
    /// The punch with a peer ended; whether it is connected directly now.
    Ended(PeerId, bool),
}

pub const CIRCUIT_CLOSED: Saw = Saw::Closed(ConnectionPath::Relayed);
pub const DIRECT_OPENED: Saw = Saw::Opened(ConnectionPath::Direct);
pub const DIRECT_PROVED: Saw = Saw::Proved(ConnectionPath::Direct);

/// What a node looks like now.
#[derive(Clone, Debug, Default)]
pub struct Look {
    /// What happened so far, in order.
    pub saw: Vec<Saw>,
    /// How many of its dials failed.
    pub failed_dials: usize,
    /// How many connections count as incoming.
    pub incoming: usize,
    /// Whether the connection gate and hole punching hold nothing.
    pub clean: bool,
}

impl Look {
    pub fn count(&self, what: Saw) -> usize {
        self.saw.iter().filter(|saw| **saw == what).count()
    }

    /// The results of all punches: whether each was direct.
    pub fn results(&self) -> Vec<bool> {
        let results = self.saw.iter().filter_map(|saw| match saw {
            Saw::Ended(_, direct) => Some(*direct),
            Saw::Opened(_) | Saw::Proved(_) | Saw::Closed(_) => None,
        });
        results.collect()
    }

    /// Whether the relayed connection ended with one result.
    pub fn is_over(&self) -> bool {
        self.count(CIRCUIT_CLOSED) == 1 && !self.results().is_empty()
    }
}

/// A running node.
pub struct PunchNode {
    pub id: PeerId,
    pub address: Multiaddr,
    network: Network,
    calls: mpsc::UnboundedSender<PeerId>,
    look: watch::Receiver<Look>,
    running: JoinHandle<()>,
}

impl Drop for PunchNode {
    fn drop(&mut self) {
        self.running.abort();
    }
}

fn swarm_of(
    network: &Network,
    key: &FastKey,
    address: &Multiaddr,
    router: Router,
    places: u32,
) -> NodeOf {
    let (id, keypair) = (key.peer_id(), key.keypair());
    let wires = Wires {
        network: network.clone(),
        peer: id,
        address: address.clone(),
        arrives: network.joins(id, address, router),
        listens: None,
    };
    let transport = wires
        .upgrade(Version::V1Lazy)
        .authenticate(tls::Config::new(&keypair).unwrap())
        .multiplex(yamux::Config::default())
        .timeout(PATIENCE)
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed();
    let rules = PunchRules {
        policy: DialPolicy::Public,
        public_addresses: vec![address.clone()],
    };
    let mut gate = small_gate();
    gate.limits.max_established_incoming = places;
    let parts = Parts {
        gate: ConnectionGate::from_config(gate),
        punch: Punching::new(id, rules),
    };
    let policy = NodeProofPolicy {
        accepted: PowDifficulty::FLOOR,
        deadline: PROOF_DEADLINE,
    };
    let own = verify_node_proof(&key.public, &key.floor_proof(), PowDifficulty::FLOOR).unwrap();
    let config = swarm::Config::with_tokio_executor().with_idle_connection_timeout(NEVER_IDLE);
    let behaviour = NodeProofGate::new(parts, policy, own);
    let mut swarm = Swarm::new(transport, behaviour, id, config);
    // Behind its router a node listens in a network of its own.
    let lan = format!("/ip4/192.168.{}.5/tcp/4001", key.public[0]);
    swarm.listen_on(lan.parse().unwrap()).unwrap();
    // The relay gave it a place.
    swarm.add_external_address(behind_the_relay(id));
    // What identify tells every behaviour about an address that some peer reported.
    let candidate = NewExternalAddrCandidate { addr: address };
    let punch = &mut swarm.behaviour_mut().inner_mut().punch;
    punch.on_swarm_event(FromSwarm::NewExternalAddrCandidate(candidate));
    // It listens on a public IPv6 address too: without one it takes no such address of a peer.
    let ipv6 = NewListenAddr {
        listener_id: ListenerId::next(),
        addr: &"/ip6/2001:4860::5/tcp/4001".parse().unwrap(),
    };
    punch.on_swarm_event(FromSwarm::NewListenAddr(ipv6));
    swarm
}

type NodeOf = Swarm<NodeProofGate<Parts>>;

/// Does with `event` what the loop of a node does, and says what happened.
fn on_event(swarm: &mut NodeOf, event: SwarmEvent<GateEvent<PartsEvent>>) -> Option<Saw> {
    match event {
        SwarmEvent::ConnectionEstablished { endpoint, .. } => {
            Some(Saw::Opened(ConnectionPath::at(&endpoint)))
        }
        SwarmEvent::ConnectionClosed { endpoint, .. } => {
            Some(Saw::Closed(ConnectionPath::at(&endpoint)))
        }
        SwarmEvent::Behaviour(GateEvent::NodeVerified { peer, connection }) => {
            let parts = swarm.behaviour_mut().inner_mut();
            let room = parts.gate.ledger().check_dial_for_peer(Some(&peer), &[]);
            parts.punch.proven(connection, room.is_ok(), Instant::now());
            None
        }
        SwarmEvent::Behaviour(GateEvent::Inner(PartsEvent::Punch(ended))) => {
            let PunchEnded { peer, direct } = ended;
            Some(Saw::Ended(peer, direct))
        }
        _ => None,
    }
}

impl PunchNode {
    /// The node of `key`, which others see at `address` behind `router`. It knows that
    /// address, as a node does that others told it.
    pub fn start(network: &Network, key: &FastKey, address: &str, router: Router) -> Self {
        Self::with_places(network, key, address, router, 8)
    }

    /// A node with `places` for incoming connections.
    pub fn with_places(
        network: &Network,
        key: &FastKey,
        address: &str,
        router: Router,
        places: u32,
    ) -> Self {
        let address: Multiaddr = address.parse().unwrap();
        let mut swarm = swarm_of(network, key, &address, router, places);
        let id = key.peer_id();
        let (calls, mut called) = mpsc::unbounded_channel();
        let (show, look) = watch::channel(Look::default());
        let running = tokio::spawn(async move {
            let mut paths = std::collections::HashMap::new();
            loop {
                let event = tokio::select! {
                    event = swarm.select_next_some() => event,
                    Some(peer) = called.recv() => {
                        let dial = DialOpts::peer_id(peer).addresses(vec![behind_the_relay(peer)]);
                        swarm.dial(dial.build()).unwrap();
                        continue;
                    }
                };
                if let SwarmEvent::ConnectionEstablished {
                    connection_id,
                    endpoint,
                    ..
                } = &event
                {
                    paths.insert(*connection_id, ConnectionPath::at(endpoint));
                }
                let failed = matches!(event, SwarmEvent::OutgoingConnectionError { .. });
                let proved = match &event {
                    SwarmEvent::Behaviour(GateEvent::NodeVerified { connection, .. }) => {
                        Some(Saw::Proved(paths[connection]))
                    }
                    _ => None,
                };
                let saw = proved.or(on_event(&mut swarm, event));
                let parts = swarm.behaviour().inner();
                let ledger = parts.gate.ledger();
                show.send_modify(|look| {
                    look.saw.extend(saw);
                    look.failed_dials += usize::from(failed);
                    look.incoming = ledger.established_incoming();
                    look.clean = ledger.is_empty() && parts.punch.held() == 0;
                });
            }
        });
        Self {
            id,
            address,
            network: network.clone(),
            calls,
            look,
            running,
        }
    }

    /// Connects to `peer` through the relay.
    pub fn calls(&self, peer: PeerId) {
        self.calls.send(peer).unwrap();
    }

    /// What the node looks like now.
    pub fn look(&self) -> Look {
        self.look.borrow().clone()
    }

    /// Whether the node still runs: a panic of a behaviour ends it.
    pub fn is_alive(&self) -> bool {
        !self.running.is_finished()
    }

    /// The addresses that it dialed directly so far.
    pub fn dialed(&self) -> Vec<Multiaddr> {
        self.network.dialed_by(&self.address)
    }

    /// Waits until the node dialed `count` addresses directly.
    pub async fn dials(&self, count: usize) {
        let dials = async {
            while self.dialed().len() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let _ = tokio::time::timeout(PATIENCE, dials).await;
    }

    /// Waits until the node looks as `wanted`, and says what it looks like then or when the
    /// patience of the test ends.
    pub async fn once(&self, wanted: impl Fn(&Look) -> bool) -> Look {
        let mut look = self.look.clone();
        let waits = look.wait_for(|look| wanted(look));
        let _ = tokio::time::timeout(PATIENCE, waits).await;
        self.look()
    }

    /// Asserts that the relayed connection is over in `look`, with `direct` as its one
    /// result.
    #[track_caller]
    pub fn assert_over(&self, look: &Look, direct: bool) {
        assert!(self.is_alive(), "the node is gone");
        let closed = look.count(CIRCUIT_CLOSED);
        assert_eq!(closed, 1, "the relayed connection stays: {:?}", look.saw);
        assert_eq!(look.results(), [direct], "one result: {:?}", look.saw);
    }
}
