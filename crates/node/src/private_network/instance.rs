// SPDX-License-Identifier: AGPL-3.0-only
//! The `libp2p` instance of one private network, and the tasks that run them.
//!
//! Each network has its own swarm, `PeerId`, key, port and connection counts;
//! nothing is shared with the public instance or with another network (ADR 0003
//! section 3.1). An instance dials only the peers its owner lists: it joins no
//! DHT and keeps no peer cache. It serves the objects that its owner stored for the network,
//! and no other store.
//!
//! It passes data on between two members that cannot reach each other when its owner says so
//! with `--member-forwarding` (ADR 0040, [`Forwarder`]). A member reaches such a target only
//! over a connection that the target dialed to this instance: nothing is dialed for a path,
//! and 8 of those connections stay open while nothing runs on them. Every connection of the
//! instance has passed the network key, so a peer without the key neither forwards here nor is
//! forwarded to. The connections that this instance dialed stay open at its own end, whatever
//! the option says, so that a forwarder can reach it: it serves the objects of the network on
//! the paths that come there ([`Target`]). Its own pulls use the members with a connection as
//! forwarders to a listed peer that it cannot dial.

use std::{
    collections::{HashMap, HashSet},
    future::pending,
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    swarm::{DialError, SwarmEvent, dial_opts::DialOpts},
    tls,
};
use pigeon_net::{
    blocks::protocol as blocks_protocol,
    bulk::BulkEvent,
    forwarding::PathNetwork,
    transport::{TransportWindows, transport_stream_limit},
};
use pigeon_platform::key_files::NodeInstanceName;
use pigeon_proto::identity_records::NetworkId;
use tokio::task::{Id, JoinError, JoinSet};

use super::{OpenedNetwork, PrivateBehaviour, PrivateBehaviourEvent, transport::private_transport};
use crate::{
    config::{Config, PeerAddr},
    forwarding::{
        Ends, Forwarder, ForwardingCounts, LinkSource, OwnEnd, PrivateEnds, SecondHop, Target,
    },
    listen_address::with_local_peer_id,
    node::{NodeError, SUMMARY_INTERVAL, reserve_listen_port},
    objects::{ListedPeers, ObjectServing, ObjectStreams, PullLinks, ThroughOthers},
    port_registry::{PortLease, PortRegistry},
};

/// Why an instance ended. An instance never ends while its node runs, so the
/// node stops.
#[derive(Debug, thiserror::Error)]
pub enum InstanceEnded {
    /// The listener closed: no member could reach the instance any more.
    #[error("the listener of the private network {} closed", .network.as_str())]
    ListenerClosed {
        /// The name of the instance.
        network: NodeInstanceName,
        /// Why the transport closed it, when it gave a reason.
        #[source]
        reason: Option<std::io::Error>,
    },
    /// The task of an instance panicked.
    #[error(
        "the task of the private network {} failed",
        .network.as_ref().map_or("?", NodeInstanceName::as_str)
    )]
    Task {
        /// The name of the instance.
        network: Option<NodeInstanceName>,
        /// The panic of the task.
        #[source]
        reason: JoinError,
    },
}

/// The instance of one private network, listening and not yet running.
pub struct PrivateInstance {
    id: NetworkId,
    name: NodeInstanceName,
    swarm: Swarm<PrivateBehaviour>,
    peers: Vec<PeerAddr>,
    redial_interval: Duration,
    connected: HashSet<PeerId>,
    /// Passes data on between two members of this network.
    forwarder: Forwarder,
    /// What serves the objects of this network, on a node that stores some.
    objects: ObjectStreams,
    /// The connections and the dials of the pulls of this network.
    pulls: PullLinks,
    /// Serves the members that reach this instance only through another one. Its links are the
    /// connections that this instance dialed.
    target: Target,
    /// The port of the listener, held in the registry while the instance lives.
    _port: Option<PortLease>,
}

impl PrivateInstance {
    /// Builds the swarm of `opened` and starts listening on the address of the
    /// network, with its port held in `registry`. The `pnet` key is used up here.
    ///
    /// # Errors
    /// [`NodeError`] when the swarm cannot be built or the address cannot be
    /// used, among them a port that `registry` refuses.
    pub fn new(
        config: &Config,
        opened: OpenedNetwork,
        registry: &PortRegistry,
    ) -> Result<Self, NodeError> {
        let OpenedNetwork {
            network,
            keypair,
            key,
        } = opened;
        let gate = config
            .private_gate_config(&network)
            .map_err(NodeError::build)?;
        let port_range = config.port_range().map_err(NodeError::build)?;
        let handshake_timeout = gate.limits.handshake_timeout;
        let prefixes = gate.limits.prefixes;
        let streams = config.streams_per_connection_cap();
        let bulk = config
            .bulk_limits(gate.limits.max_established_incoming)
            .map_err(NodeError::build)?;
        let listed: HashSet<_> = network.peers().iter().map(|peer| peer.peer_id).collect();
        let forwarding = config
            .member_forwarding(PathNetwork::Private)
            .map_err(NodeError::build)?;
        let limits = forwarding.limits;
        let end = OwnEnd {
            inner: keypair
                .path_end(None, limits.handshake())
                .map_err(NodeError::build)?,
            judge: Ends::Private(PrivateEnds),
            limits,
        };
        let own = keypair.peer_id();
        let links = LinkSource::Dialed(listed.clone());
        let forwarder = Forwarder::new(forwarding, own, prefixes, links);
        let through = ThroughOthers::new(own, end.clone(), forwarder.first_hops(), None);
        let target = Target::new(end, listed.clone());
        let pulls = PullLinks::new(bulk.per_connection(), Some(listed)).going(through);
        let windows = TransportWindows::node(streams);
        let mut swarm = SwarmBuilder::with_existing_identity(keypair.for_swarm())
            .with_tokio()
            .with_other_transport(|keypair| {
                Ok(private_transport(key, tls::Config::new(keypair)?, windows))
            })
            .map_err(NodeError::build)?
            .with_behaviour(|keypair| PrivateBehaviour::new(keypair.public(), gate, bulk))
            .map_err(NodeError::build)?
            .with_swarm_config(|swarm| {
                swarm
                    .with_idle_connection_timeout(config.idle_connection_timeout())
                    .with_max_negotiating_inbound_streams(transport_stream_limit(streams))
            })
            // It covers the whole setup, the 24 bytes that `pnet` waits for included.
            .with_connection_timeout(handshake_timeout)
            .build();
        let (addr, port) = reserve_listen_port(registry, port_range, network.listen())?;
        swarm
            .listen_on(addr.clone())
            .map_err(|reason| NodeError::Listen { addr, reason })?;
        Ok(Self {
            id: network.id().clone(),
            name: network.instance_name().clone(),
            swarm,
            peers: network.peers().to_vec(),
            redial_interval: config.redial_interval(),
            connected: HashSet::new(),
            forwarder,
            objects: ObjectStreams::none(prefixes),
            pulls,
            target,
            _port: port,
        })
    }

    /// Serves the objects of this network, and lets the pulls of `objects` use its connections.
    /// Without `objects` the instance does not offer the block protocol.
    #[must_use]
    pub fn serving_objects(mut self, objects: Option<&ObjectServing>) -> Self {
        let Some(objects) = objects else {
            return self;
        };
        let listed = self.peers.iter().map(|peer| peer.peer_id).collect();
        let server = objects.server(self.name.clone(), ListedPeers::Private(listed));
        self.swarm.behaviour_mut().bulk.offer(blocks_protocol());
        self.objects.serve_from(server);
        objects.pull_through(self.name.clone(), &self.pulls);
        self
    }

    /// The instances of `opened`, in their order, with their ports held in the
    /// registry of the process, which the public instance shares.
    ///
    /// # Errors
    /// The [`NodeError`] of the first one that cannot start.
    pub fn build_all(config: &Config, opened: Vec<OpenedNetwork>) -> Result<Vec<Self>, NodeError> {
        let registry = PortRegistry::process();
        opened
            .into_iter()
            .map(|network| Self::new(config, network, &registry))
            .collect()
    }

    /// The identity of this instance, which no other network has.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// What this instance passed on for others, since it started.
    #[must_use]
    pub fn forwarding_counts(&self) -> ForwardingCounts {
        self.forwarder.counts()
    }

    /// Serves until the listener closes and says why it ended.
    async fn run(mut self) -> InstanceEnded {
        let mut redial = tokio::time::interval(self.redial_interval);
        redial.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut summary = tokio::time::interval(SUMMARY_INTERVAL);
        summary.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = redial.tick() => self.dial_missing_peers(),
                _ = summary.tick() => self.objects.flush_summary(),
                event = self.swarm.select_next_some() => {
                    if let Some(ended) = self.on_event(event) {
                        return ended;
                    }
                }
                Some(hop) = self.forwarder.next_second_hop() => self.open_second_hop(hop),
                work = self.pulls.next_work() => self
                    .pulls
                    .perform(work, &mut self.swarm, |behaviour| &mut behaviour.bulk),
            }
        }
    }

    /// Opens the hop that a path asked for. A private network has no classes: a
    /// peer with its key is a member.
    fn open_second_hop(&mut self, hop: SecondHop) {
        let bulk = &mut self.swarm.behaviour_mut().bulk;
        self.forwarder.open(hop, None, bulk);
    }

    /// Dials every listed peer that holds no connection, unless a dial to it is in progress.
    /// A pull may add one dial of its own to a peer beside that one.
    fn dial_missing_peers(&mut self) {
        for peer in &self.peers {
            if self.connected.contains(&peer.peer_id) {
                continue;
            }
            let dial = DialOpts::peer_id(peer.peer_id)
                .addresses(vec![peer.addr.clone()])
                .build();
            if let Err(err) = self.swarm.dial(dial) {
                // Includes a dial already in progress; the next tick retries.
                tracing::debug!(peer_id = %peer.peer_id, %err, "private dial not started");
            }
        }
    }

    /// Takes one event of the swarm; `Some` when the instance cannot go on.
    fn on_event(&mut self, event: SwarmEvent<PrivateBehaviourEvent>) -> Option<InstanceEnded> {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => self.report_address(address),
            SwarmEvent::ListenerClosed { reason, .. } => {
                return Some(InstanceEnded::ListenerClosed {
                    network: self.name.clone(),
                    reason: reason.err(),
                });
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                self.objects.connected(connection_id, &endpoint);
                // Without classes both ends offer their protocols from the start.
                self.pulls.connected(connection_id, peer_id, &endpoint);
                self.pulls.is_ready(connection_id);
                let bulk = &mut self.swarm.behaviour_mut().bulk;
                self.forwarder
                    .connected(connection_id, peer_id, &endpoint, bulk);
                // An instance dials the peers that its owner lists and nobody else.
                if endpoint.is_dialer() && self.target.link_opened(connection_id) {
                    bulk.keep_open(peer_id, connection_id, true);
                }
                if self.connected.insert(peer_id) {
                    self.report_peer(peer_id, "private peer connected");
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                self.objects.closed(connection_id);
                self.pulls.closed(connection_id);
                let bulk = &mut self.swarm.behaviour_mut().bulk;
                self.forwarder.closed(connection_id, bulk);
                self.target.link_closed(connection_id);
                if num_established == 0 {
                    self.connected.remove(&peer_id);
                    self.report_peer(peer_id, "private peer disconnected");
                }
            }
            SwarmEvent::Behaviour(PrivateBehaviourEvent::Bulk(event)) => match event {
                BulkEvent::Inbound(stream) if *stream.protocol() == blocks_protocol() => {
                    self.objects.serve(stream, None);
                }
                event => {
                    if let Some(event) = self.pulls.take(event) {
                        self.on_forwarding_event(event);
                    }
                }
            },
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer_id),
                connection_id,
                error,
            } => {
                self.pulls.dial_ended(connection_id);
                self.report_failed_dial(peer_id, &error);
            }
            // Any host can make an incoming handshake fail: it writes no line.
            _ => {}
        }
        None
    }

    /// An event of a bulk stream that is no stream of the block protocol: one on a link is for
    /// the target, and any other for the forwarder.
    fn on_forwarding_event(&mut self, event: BulkEvent) {
        let server = self.objects.of_a_path();
        let event = self.target.take(event, &self.forwarder, |_| None, server);
        if let Some(event) = event {
            self.forwarder.on_bulk_event(event, |_| None);
        }
    }

    fn report_address(&self, address: Multiaddr) {
        let addr = with_local_peer_id(address, self.local_peer_id());
        tracing::info!(network = self.name.as_str(), %addr, "private network listening");
    }

    fn report_peer(&self, peer_id: PeerId, change: &'static str) {
        tracing::info!(network = self.name.as_str(), %peer_id, "{change}");
    }

    /// The redial interval bounds these lines. A peer with another network key
    /// looks like a peer that does not answer: `pnet` has no refusal.
    fn report_failed_dial(&self, peer_id: PeerId, error: &DialError) {
        tracing::debug!(network = self.name.as_str(), %peer_id, %error, "private dial failed");
    }
}

/// The running instances, one task each. Dropping it stops them all.
pub struct RunningNetworks {
    networks: Vec<NetworkId>,
    tasks: JoinSet<InstanceEnded>,
    /// The name of the instance that each task runs, for a task that fails.
    names: HashMap<Id, NodeInstanceName>,
}

impl RunningNetworks {
    /// Runs every instance on its own task.
    #[must_use]
    pub fn start(instances: Vec<PrivateInstance>) -> Self {
        let networks = instances
            .iter()
            .map(|instance| instance.id.clone())
            .collect();
        let mut tasks = JoinSet::new();
        let mut names = HashMap::new();
        for instance in instances {
            let name = instance.name.clone();
            names.insert(tasks.spawn(instance.run()).id(), name);
        }
        Self {
            networks,
            tasks,
            names,
        }
    }

    /// The networks that run. One of the configuration is not among them when the data
    /// directory has no key file for it, or when its stores are closed for this run
    /// ([`open_networks`](crate::networks::open_networks)).
    #[must_use]
    pub fn networks(&self) -> &[NetworkId] {
        &self.networks
    }

    /// Waits until an instance ends, which is a fault. Never completes on a node
    /// with no private network.
    pub async fn ended(&mut self) -> InstanceEnded {
        match self.tasks.join_next().await {
            Some(Ok(ended)) => ended,
            Some(Err(reason)) => InstanceEnded::Task {
                network: self.names.remove(&reason.id()),
                reason,
            },
            None => pending().await,
        }
    }
}

#[cfg(test)]
mod tests;
