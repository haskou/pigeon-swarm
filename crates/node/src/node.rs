// SPDX-License-Identifier: AGPL-3.0-only
//! The node: one `libp2p` swarm (TCP, and QUIC when its owner lists a QUIC address, with TLS 1.3
//! and Yamux) with the mailbox (`/pigeon/mailbox/1`) and directory request-response protocols
//! and `identify`. There is no `ping` (ADR 0021 section 2.14, `swarm`). `/pigeon/mailbox/0` is
//! retired: the swarm does not register its protocol id, so a dial to it fails as an
//! unsupported protocol.
//!
//! This is the public instance; each private network has an instance of its own
//! ([`crate::private_network`]). The node forwards no request to
//! its peers: a write reaches a mailbox only through the verified `Put` of `/pigeon/mailbox/1`.
//! With `--member-forwarding` it passes encrypted bytes on between two nodes, and it cannot read
//! them ([`crate::forwarding`]). Replication of blobs with their proofs is not built (ADR 0021
//! section 2.11).
//!
//! The default listen address is TCP only: the QUIC transport stays built in, but it listens
//! only on an address the owner passes to `--listen`, and the node then warns once at start
//! (spec section 4.5, "Residual, QUIC listener turned on by its owner").

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, atomic::AtomicU64},
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId,
    core::transport::ListenerId,
    futures::StreamExt as _,
    swarm::{ConnectionId, SwarmEvent},
};
use pigeon_crypto::node_pow::{OWN_DIFFICULTY, verify_node_proof};
use pigeon_net::{
    blocks::protocol as blocks_protocol, budget::ByteBudget, forwarding::PathNetwork,
};
use pigeon_platform::key_files::NodeInstanceName;
use tokio::sync::mpsc;

use crate::{
    bootstrap::Bootstrap,
    config::{Config, PeerAddr, PortRange},
    connection_gate::ConnectionPath,
    directory::DirectoryService,
    forwarding::{Ends, Forwarder, Forwarding, LinkSource, OwnEnd, PublicEnds, Target},
    identity::{
        NodeKeypair,
        proof::{OwnProof, grind_target},
    },
    listen_address::{is_plain_tcp_listen, with_local_peer_id},
    mailbox_v1::{MailboxV1Service, replica::ReplicaPeers},
    networks::{AccountProofs, ClientNetworks, ConnectionProofs, ConnectionScopes},
    node_proof::{ConnectionClass, GateEvent},
    notify::{ConnectionClasses, NotifyServing},
    objects::{ListedPeers, ObjectServing, ObjectStreams, PullLinks, ThroughOthers},
    peer_cache::PeerCache,
    port_registry::{PortLease, PortRegistry},
    punch::PunchRules,
    registry::rate::RegisterLimiter,
    relay::{
        admission::Reservations,
        circuit_dials::is_behind_a_relay,
        server::{RelayAddresses, RelayServer},
    },
};

mod bootstrap_events;
mod bulk_events;
mod connected_peers;
mod directory_budget;
mod directory_events;
mod directory_jobs;
mod drop_summary;
mod forwarding_events;
mod listen_port;
mod mailbox_budget;
mod mailbox_jobs;
mod mailbox_v1_events;
mod network_events;
mod notify_events;
mod relay_events;
mod relay_guest;
mod request_policy;
mod response_budget;
mod swarm;

use connected_peers::ConnectedPeers;
use directory_jobs::DirectoryJobs;
use drop_summary::Protocol;
pub(crate) use drop_summary::SUMMARY_INTERVAL;
pub(crate) use listen_port::reserve as reserve_listen_port;
use mailbox_jobs::MailboxJobs;
use relay_guest::RelayGuest;
use request_policy::RequestPolicy;
pub use swarm::{
    Behaviour, BehaviourEvent, NodeError, NodeSwarm, ReadBudgets, SwarmProof, SwarmRelay,
    SwarmTimeouts, build_swarm_with_identity,
};
pub(crate) use swarm::{IDENTIFY_PROTOCOL_VERSION, agent_version};

/// What a running node reports to its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// A listen address is active; it ends in `/p2p/<peer-id>`.
    Listening(Multiaddr),
    /// A listen address is no longer active (same form as `Listening`).
    StoppedListening(Multiaddr),
    /// The first direct connection to a peer is up.
    PeerConnected(PeerId),
    /// The last direct connection to a peer is gone.
    PeerDisconnected(PeerId),
    /// The number of distinct peers that hold an authenticated connection (a
    /// verified node proof and a verified signed peer record) changed.
    AuthenticatedPeers(u32),
}

/// A node ready to run.
pub struct Node {
    swarm: NodeSwarm,
    peers: Vec<PeerAddr>,
    /// The peers that get replica treatment on `/pigeon/mailbox/1` (ADR 0021
    /// section 2.5): the `--peer`s.
    replica_peers: ReplicaPeers,
    redial_interval: Duration,
    /// The request-rate rules.
    request_policy: RequestPolicy,
    /// The directory service, when this node serves one.
    directory: DirectoryJobs,
    /// The `/pigeon/mailbox/1` service, when this node serves one, run
    /// off the swarm loop in three classes of job, behind the `Register` rate of
    /// the source prefix.
    mailbox_jobs: MailboxJobs,
    /// The notify streams, when this node serves them (ADR 0036).
    notify: Option<NotifyServing>,
    /// The classes of request each open connection has carried, which decide
    /// the notify protocols it may hold (ADR 0036 rule 1).
    classes: ConnectionClasses,
    /// The network each open connection is in (ADR 0038 section 2.1).
    scopes: ConnectionScopes,
    /// The account that each open connection proved (ADR 0039 section 2.1).
    proofs: ConnectionProofs,
    /// What checks the account proofs, when this node serves mailboxes: they are
    /// where the challenges come from. Without it every proof fails.
    account_proofs: Option<AccountProofs>,
    /// The sets of stores beside the public one. Without them a connection that
    /// named a network gets no answer, never one of the public network.
    networks: Option<Arc<ClientNetworks>>,
    connected: ConnectedPeers,
    /// The peer cache, the addresses of the invitation the node was started
    /// with, and the rounds of dials that join them (ADR 0010).
    bootstrap: Bootstrap,
    /// The addresses of the circuit relay, on a node that runs one.
    relay: Option<RelayAddresses>,
    /// The other side of it: the relays that this node asks and the peers behind one.
    guest: RelayGuest,
    /// The bytes that went through a circuit at this node, as the relay or as one end.
    relayed_bytes: Arc<AtomicU64>,
    /// Passes data on between two nodes that cannot reach each other (ADR 0040).
    forwarder: Forwarder,
    /// Serves the nodes that reach this one only through a relay that forwards. Its links are
    /// the connections with a reservation of this node.
    target: Target,
    /// The connections to close, because their guest has its place at the relay on a newer
    /// one.
    replaced: mpsc::UnboundedReceiver<ConnectionId>,
    /// What serves the objects of the public network, on a node that stores some.
    objects: ObjectStreams,
    /// The connections and the dials of the pulls of the public network.
    pulls: PullLinks,
    /// The port of each listener, held in the registry for as long as the
    /// listener lives.
    port_leases: HashMap<ListenerId, PortLease>,
}

/// The policy of the exchange and the own proof, which must verify for the key
/// of `identity` at the difficulty the node grinds at: a proof of another key
/// would make every peer refuse this node (ADR 0034 section 2.7).
fn swarm_proof(
    config: &Config,
    identity: &NodeKeypair,
    own: &OwnProof,
) -> Result<SwarmProof, NodeError> {
    let policy = config.node_proof_policy().map_err(NodeError::build)?;
    let target = grind_target(policy.accepted, OWN_DIFFICULTY);
    verify_node_proof(&identity.public_bytes(), &own.proof().to_bytes(), target)
        .map_err(NodeError::OwnProof)?;
    Ok(SwarmProof {
        policy,
        own: own.proof(),
    })
}

/// Warns once for every listen address that is not plain TCP: only a firewall rule of the
/// host bounds what QUIC handshakes from real addresses cost the node, so an owner who
/// turns QUIC on is told where the rule is. Called at start, never per connection: no network input
/// writes this line, and it holds the owner's own address and no secret.
fn warn_about_udp_listeners(addresses: &[Multiaddr]) {
    for address in addresses
        .iter()
        .filter(|address| !is_plain_tcp_listen(address))
    {
        tracing::warn!(
            "QUIC listener on {address}: this node cannot limit what a flood of QUIC handshakes \
             from real addresses costs it; load the firewall rule of docs/guide/node.md, \
             QUIC listener, on the host"
        );
    }
}

/// Whether this node listens at `address` itself. The address of a reservation is one at a
/// relay: a node that has only such ones listens nowhere.
fn is_direct(address: &Multiaddr) -> bool {
    ConnectionPath::inbound(address) == ConnectionPath::Direct
}

/// Listens on each of `addresses`; the port of each listener is held in `registry`.
fn listen(
    swarm: &mut NodeSwarm,
    addresses: &[Multiaddr],
    registry: &PortRegistry,
    range: PortRange,
) -> Result<HashMap<ListenerId, PortLease>, NodeError> {
    let mut leases = HashMap::new();
    for addr in addresses {
        let (addr, lease) = listen_port::reserve(registry, range, addr)?;
        let listener = swarm
            .listen_on(addr.clone())
            .map_err(|reason| NodeError::Listen { addr, reason })?;
        if let Some(lease) = lease {
            leases.insert(listener, lease);
        }
    }
    Ok(leases)
}

/// This node as an end of the paths of the public network, with its node proof.
fn path_end(
    identity: &NodeKeypair,
    proof: &SwarmProof,
    forwarding: &Forwarding,
) -> Result<OwnEnd, NodeError> {
    let limits = forwarding.limits;
    let own = proof.own.to_bytes();
    Ok(OwnEnd {
        inner: identity
            .path_end(Some(own), limits.handshake())
            .map_err(NodeError::build)?,
        judge: Ends::Public(PublicEnds {
            accepted: proof.policy.accepted,
        }),
        limits,
    })
}

/// The pulls of a node with at most `connections` incoming connections. They go through a relay
/// that forwards when no direct connection leads to a node; `end` is this node on such a path.
fn pull_links(
    config: &Config,
    connections: u32,
    own: PeerId,
    end: OwnEnd,
    forwarder: &Forwarder,
) -> Result<PullLinks, NodeError> {
    let streams = config.bulk_limits(connections).map_err(NodeError::build)?;
    let policy = Some(config.dial_policy());
    let through = ThroughOthers::new(own, end, forwarder.first_hops(), policy);
    Ok(PullLinks::new(streams.per_connection(), None).going(through))
}

impl Node {
    /// Builds the swarm with the key of `identity` (one copy, see
    /// [`build_swarm_with_identity`]) and starts listening on every configured
    /// address. `own` is the proof of work of the key of `identity`: the node
    /// sends it to every peer it proves itself to (ADR 0034 section 2.4).
    ///
    /// # Errors
    /// [`NodeError`] when the swarm cannot be built, an address cannot be used,
    /// or `own` is not a proof of the key of `identity` at the difficulty the
    /// node grinds at.
    pub fn with_identity(
        config: &Config,
        identity: &NodeKeypair,
        own: &OwnProof,
    ) -> Result<Self, NodeError> {
        Self::with_registry(config, identity, own, &PortRegistry::process())
    }

    /// Like [`Node::with_identity`] with the ports of its listeners held in
    /// `registry`: a port 0 takes a free port of `--port-range-start` to
    /// `--port-range-end`, and an explicit port is claimed as given. A node
    /// that is dropped, or a listener that closes, returns its ports.
    ///
    /// # Errors
    /// [`NodeError`] when the swarm cannot be built or an address cannot be used,
    /// among them a port that `registry` refuses.
    pub fn with_registry(
        config: &Config,
        identity: &NodeKeypair,
        own: &OwnProof,
        registry: &PortRegistry,
    ) -> Result<Self, NodeError> {
        let port_range = config.port_range().map_err(NodeError::build)?;
        let gate = config.gate_config().map_err(NodeError::build)?;
        let job_bound = config
            .verification_limits()
            .map_err(NodeError::build)?
            .directory_jobs()
            .get();
        let mailbox_limits = config.mailbox_job_limits().map_err(NodeError::build)?;
        let budgets = config.mailbox_budgets().map_err(NodeError::build)?;
        let directory_budgets = config.directory_budgets().map_err(NodeError::build)?;
        let register_limiter = RegisterLimiter::new(
            config.register_rate().map_err(NodeError::build)?,
            config.parking_limits().total,
        );
        let proof = swarm_proof(config, identity, own)?;
        let relayed_bytes = Arc::default();
        let reserved = Reservations::default();
        let forwarding = config
            .member_forwarding(PathNetwork::Public)
            .map_err(NodeError::build)?;
        let end = path_end(identity, &proof, &forwarding)?;
        let forwarder = Forwarder::new(
            forwarding,
            identity.peer_id(),
            gate.limits.prefixes,
            LinkSource::Reservations(reserved.clone()),
        );
        let relay_client = config.relay_client().map_err(NodeError::build)?;
        let (replaced_sender, replaced) = mpsc::unbounded_channel();
        let relay = config
            .relay_limits()
            .map_err(NodeError::build)?
            .map(|limits| RelayServer {
                limits,
                prefixes: gate.limits.prefixes,
                relayed_bytes: Arc::clone(&relayed_bytes),
                reserved,
                replaced: replaced_sender,
            });
        let relay_addresses = relay
            .is_some()
            .then(|| RelayAddresses::new(config.dial_policy(), &relay_client.public_addresses));
        let mut swarm = build_swarm_with_identity(
            identity,
            SwarmTimeouts {
                request: config.request_timeout(),
                idle_connection: config.idle_connection_timeout(),
            },
            gate.clone(),
            config.streams_per_connection_cap(),
            ReadBudgets {
                mailbox: ByteBudget::new(budgets.read_bytes()),
                directory: ByteBudget::new(directory_budgets.read_bytes()),
            },
            proof,
            SwarmRelay {
                server: relay,
                relayed_bytes: Arc::clone(&relayed_bytes),
                punch: PunchRules {
                    policy: config.dial_policy(),
                    public_addresses: relay_client.public_addresses.clone(),
                },
                ..SwarmRelay::default()
            },
        )?;
        for named in &relay_client.public_addresses {
            swarm.add_external_address(named.clone());
        }
        warn_about_udp_listeners(&config.listen);
        let port_leases = listen(&mut swarm, &config.listen, registry, port_range)?;
        let own_id = identity.peer_id();
        let most_incoming = gate.limits.max_established_incoming;
        let pulls = pull_links(config, most_incoming, own_id, end.clone(), &forwarder)?;
        let listed = config.peers.iter().map(|peer| peer.peer_id);
        Ok(Self {
            swarm,
            peers: config.peers.clone(),
            replica_peers: ReplicaPeers::from_configured(listed.clone()),
            redial_interval: config.redial_interval(),
            request_policy: RequestPolicy::new(config, &gate.limits),
            directory: DirectoryJobs::none(job_bound, &directory_budgets),
            mailbox_jobs: MailboxJobs::none(&mailbox_limits, &budgets, register_limiter),
            notify: None,
            classes: ConnectionClasses::default(),
            scopes: ConnectionScopes::default(),
            proofs: ConnectionProofs::default(),
            account_proofs: None,
            networks: None,
            connected: ConnectedPeers::default(),
            bootstrap: Bootstrap::idle(gate.limits.handshake_timeout + proof.policy.deadline),
            relay: relay_addresses,
            guest: RelayGuest::new(config, &relay_client),
            relayed_bytes,
            forwarder,
            target: Target::new(end, listed.collect()),
            replaced,
            objects: ObjectStreams::none(gate.limits.prefixes),
            pulls,
            port_leases,
        })
    }

    /// Starts the node from `cache`, which it writes to `cache_file`, and from
    /// the addresses of the invitation it was started with (see
    /// [`crate::invitation_intake`]). Only these addresses are kept: the token
    /// and the rest of the invitation never reach the node.
    #[must_use]
    pub fn starting_from(
        mut self,
        cache: PeerCache,
        cache_file: PathBuf,
        invitation: Vec<Multiaddr>,
    ) -> Self {
        self.bootstrap = self.bootstrap.starting_from(cache, cache_file, invitation);
        self
    }

    /// The bootstrap state: the peer cache and the invitation addresses.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn bootstrap(&self) -> &Bootstrap {
        &self.bootstrap
    }

    /// Serves `/pigeon/directory/0` with `service`. Without this the node
    /// answers nothing on that protocol. The stores behind `service` must have
    /// been opened for this node's peer id (`DirectoryStores::open`).
    #[must_use]
    pub fn serving_directory(mut self, service: DirectoryService) -> Self {
        self.directory.serve(service);
        self
    }

    /// Serves `/pigeon/mailbox/1` with `service`. Without this the node answers
    /// nothing on that protocol: a request is dropped before any store access
    /// or signature check, like a request over the rate limit.
    #[must_use]
    pub fn serving_mailbox_v1(mut self, service: MailboxV1Service) -> Self {
        self.notify = service.notify().cloned();
        self.account_proofs = service.account_proofs().cloned();
        self.mailbox_jobs.serve(service);
        self
    }

    /// Serves the connections that name a network with `networks`.
    #[must_use]
    pub fn serving_networks(mut self, networks: ClientNetworks) -> Self {
        self.networks = Some(Arc::new(networks));
        self
    }

    /// Serves the objects of the public network to other nodes, and lets the pulls of `objects`
    /// use its connections. Without `objects` the node does not offer the block protocol.
    #[must_use]
    pub fn serving_objects(mut self, objects: Option<&ObjectServing>) -> Self {
        let Some(objects) = objects else {
            return self;
        };
        let listed = ListedPeers::Public(self.replica_peers.clone());
        let server = objects.server(NodeInstanceName::public(), listed);
        let bulk = &mut self.swarm.behaviour_mut().inner_mut().bulk;
        bulk.offer(blocks_protocol());
        self.objects.serve_from(server);
        objects.pull_through(NodeInstanceName::public(), &self.pulls);
        self
    }

    /// This node's identity.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Runs until `shutdown` completes, reporting on `events`.
    pub async fn run(
        mut self,
        shutdown: impl Future<Output = ()>,
        events: mpsc::UnboundedSender<NodeEvent>,
    ) {
        tracing::info!(peer_id = %self.local_peer_id(), "node starting");
        let mut redial = tokio::time::interval(self.redial_interval);
        redial.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut summary = tokio::time::interval(SUMMARY_INTERVAL);
        summary.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick of an interval is immediate: nothing was counted yet.
        summary.tick().await;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                _ = redial.tick() => self.dial_what_is_missing(),
                _ = summary.tick() => self.flush_summaries(),
                event = self.swarm.select_next_some() => self.on_swarm_event(event, &events),
                Some(hop) = self.forwarder.next_second_hop() => self.open_second_hop(hop),
                work = self.pulls.next_work() => self.work_for_a_pull(work),
                Some(finished) = self.directory.next_finished() => self.send_directory_answer(finished),
                Some(finished) = self.mailbox_jobs.next_finished() => self.send_mailbox_answer(finished),
                Some(connection) = self.replaced.recv() => self.guest_moved_from(connection),
            }
        }
        self.stopped();
    }

    /// What is still to be written when the node stops.
    fn stopped(&mut self) {
        self.flush_summaries();
        self.bootstrap.flush();
        tracing::info!("node stopped");
    }

    /// Writes the summary lines of what was dropped, and drops the `Register`
    /// buckets that are full again (every `SUMMARY_INTERVAL`, and when the node
    /// stops).
    fn flush_summaries(&mut self) {
        self.request_policy.flush_summary();
        self.mailbox_jobs.flush_summary();
        self.directory.flush_summary();
        self.objects.flush_summary();
        self.mailbox_jobs.sweep(Instant::now());
    }

    /// The class of `connection`, which the gate around the behaviours decided.
    fn class_of(&self, connection: ConnectionId) -> Option<ConnectionClass> {
        self.swarm.behaviour().class_of(connection)
    }

    /// What each redial tick does: the peers of the operator, directly and through a relay,
    /// a place at a relay, and the bootstrap.
    fn dial_what_is_missing(&mut self) {
        self.dial_missing_peers();
        self.dial_circuits();
        self.ask_a_relay();
        self.dial_bootstrap();
        self.say_if_the_relay_stays_off();
    }

    fn dial_missing_peers(&mut self) {
        for peer in &self.peers {
            if self.connected.contains(&peer.peer_id) || is_behind_a_relay(&peer.addr) {
                continue;
            }
            if let Err(err) = self.swarm.dial(peer.addr.clone()) {
                // Includes "dial already in progress"; the next tick retries.
                tracing::debug!(peer_id = %peer.peer_id, %err, "dial not started");
            }
        }
    }

    #[expect(clippy::cognitive_complexity, reason = "one arm per event, 47/25")]
    fn on_swarm_event(
        &mut self,
        event: SwarmEvent<GateEvent<BehaviourEvent>>,
        events: &mpsc::UnboundedSender<NodeEvent>,
    ) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } if is_direct(&address) => {
                self.relay_listens(&address);
                let full = with_local_peer_id(address, self.local_peer_id());
                tracing::info!(addr = %full, "listening");
                let _ = events.send(NodeEvent::Listening(full));
            }
            SwarmEvent::NewListenAddr { listener_id, .. } => self.reserved(listener_id),
            SwarmEvent::ExpiredListenAddr { address, .. } if is_direct(&address) => {
                self.relay_stops_listening(&address);
                let full = with_local_peer_id(address, self.local_peer_id());
                tracing::warn!(addr = %full, "listen address expired");
                let _ = events.send(NodeEvent::StoppedListening(full));
            }
            SwarmEvent::ListenerClosed {
                listener_id,
                addresses,
                reason,
            } => {
                self.guest_listener_closed(listener_id, reason.is_err());
                // The pair goes back to the registry, so the port can be taken again
                // (a QUIC listener turned off, networks design section 4.2.3 rule 9).
                self.port_leases.remove(&listener_id);
                for address in addresses.into_iter().filter(is_direct) {
                    self.relay_stops_listening(&address);
                    let full = with_local_peer_id(address, self.local_peer_id());
                    tracing::warn!(addr = %full, "listener closed");
                    let _ = events.send(NodeEvent::StoppedListening(full));
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } if ConnectionPath::at(&endpoint) == ConnectionPath::Direct => {
                tracing::info!(%peer_id, "connected");
                self.request_policy
                    .connection_opened(connection_id, &endpoint);
                self.bootstrap.opened(connection_id, peer_id, &endpoint);
                self.guest.opened(connection_id, peer_id, &endpoint);
                self.objects.connected(connection_id, &endpoint);
                self.pulls.connected(connection_id, peer_id, &endpoint);
                let bulk = &mut self.swarm.behaviour_mut().inner_mut().bulk;
                self.forwarder
                    .connected(connection_id, peer_id, &endpoint, bulk);
                if self.connected.opened(peer_id, connection_id) {
                    let _ = events.send(NodeEvent::PeerConnected(peer_id));
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                ..
            } => {
                self.request_policy.connection_closed(connection_id);
                self.classes.forget(connection_id);
                self.scopes.forget(connection_id);
                self.proofs.forget(connection_id);
                self.objects.closed(connection_id);
                self.pulls.closed(connection_id);
                let bulk = &mut self.swarm.behaviour_mut().inner_mut().bulk;
                self.forwarder.closed(connection_id, bulk);
                self.target.link_closed(connection_id);
                let changed = self.bootstrap.closed(connection_id);
                Self::report_authenticated(changed, events);
                if self.connected.closed(&peer_id, connection_id) {
                    tracing::info!(%peer_id, "disconnected");
                    let _ = events.send(NodeEvent::PeerDisconnected(peer_id));
                }
                self.guest_connection_ended(connection_id, peer_id);
            }
            SwarmEvent::OutgoingConnectionError {
                connection_id,
                peer_id,
                error,
            } => {
                tracing::debug!(?peer_id, %error, "outgoing connection failed");
                self.bootstrap.dial_failed(connection_id);
                self.guest_dial_failed(connection_id, peer_id);
                self.pulls.dial_ended(connection_id);
            }
            SwarmEvent::Behaviour(event) => {
                if let GateEvent::NodeVerified { connection, .. } = event {
                    self.pulls.is_ready(connection);
                }
                self.on_gated_event(event, events);
            }
            _ => {}
        }
    }

    fn send_mailbox_answer(&mut self, finished: mailbox_jobs::Finished) {
        // The answer's reserve goes into the codec, which holds it to the write's end.
        let (channel, answer, slot) = finished.into_answer();
        // Counted, not logged: a peer can make this happen with every request it
        // sends.
        self.request_policy.send_answer(
            Protocol::MailboxV1,
            &mut self.swarm.behaviour_mut().inner_mut().mailbox_v1,
            channel,
            answer,
        );
        // The job slot returns only now, with the answer taken by the swarm.
        drop(slot);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    use clap::Parser as _;

    use libp2p::multiaddr::Protocol;

    use super::*;
    use crate::{
        identity::{test_keypair, test_node_identity},
        peer_cache::PeerCacheCap,
        port_registry::{PortProbe, PortProtocol},
    };

    /// A host on which no other process holds a port: only the registry decides.
    struct FreeHost;

    impl PortProbe for FreeHost {
        fn in_use(&self, _ip: IpAddr, _protocol: PortProtocol, _port: u16) -> bool {
            false
        }
    }

    fn address(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    #[tokio::test]
    async fn a_node_keeps_the_invitation_addresses_the_dial_filter_admits() {
        let config =
            Config::try_parse_from(["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"]).unwrap();
        let (keypair, own) = test_node_identity();
        let node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap();
        assert_eq!(node.bootstrap().invitation_addresses(), &[] as &[Multiaddr]);
        let peer = test_keypair().public().to_peer_id();
        let public = address("/ip4/203.0.114.7/tcp/4001").with(Protocol::P2p(peer));
        let private = address("/ip4/10.0.0.7/tcp/4001").with(Protocol::P2p(peer));

        let node = node.starting_from(
            PeerCache::empty(PeerCacheCap::default(), config.dial_policy()),
            PathBuf::from("/dev/null/peer-cache.bin"),
            vec![public.clone(), private],
        );

        assert_eq!(node.bootstrap().invitation_addresses(), &[public]);
    }

    /// The other end of a path needs what this node asks of its neighbours, not the floor.
    #[test]
    fn an_end_of_a_path_asks_for_the_difficulty_of_the_node() {
        let arguments = ["pigeon-node", "--accepted-pow-difficulty", "31"];
        let config = Config::try_parse_from(arguments).unwrap();
        let (keypair, own) = test_node_identity();
        let proof = SwarmProof {
            policy: config.node_proof_policy().unwrap(),
            own: own.proof(),
        };
        let forwarding = config.member_forwarding(PathNetwork::Public).unwrap();

        let end = path_end(&keypair, &proof, &forwarding).unwrap();

        let Ends::Public(ends) = end.judge else {
            panic!("the gate of a private network");
        };
        assert_eq!(ends.accepted.bits(), 31);
    }

    #[test]
    fn a_change_of_the_authenticated_peers_is_reported_and_no_change_is_not() {
        let (events, mut reported) = mpsc::unbounded_channel();

        Node::report_authenticated(None, &events);
        assert!(reported.try_recv().is_err(), "nothing changed");
        Node::report_authenticated(Some(2), &events);

        assert!(matches!(
            reported.try_recv(),
            Ok(NodeEvent::AuthenticatedPeers(2))
        ));
    }

    /// The dials in flight of `node`, as the swarm counts them.
    fn pending_dials(node: &Node) -> u32 {
        node.swarm
            .network_info()
            .connection_counters()
            .num_pending_outgoing()
    }

    /// A node that starts from one private invitation address under the
    /// internal override, and the peer that address names. The tests that use
    /// it never yield to the runtime, so no packet leaves.
    fn node_inviting_a_private_address() -> (Node, PeerId) {
        let config = Config::try_parse_from([
            "pigeon-node",
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--allow-internal-addresses",
        ])
        .unwrap();
        let (keypair, own) = test_node_identity();
        let peer = test_keypair().public().to_peer_id();
        let invited = address("/ip4/10.255.255.1/tcp/4001").with(Protocol::P2p(peer));
        let node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new())
            .unwrap()
            .starting_from(
                PeerCache::empty(PeerCacheCap::default(), config.dial_policy()),
                PathBuf::from("/dev/null/peer-cache.bin"),
                vec![invited],
            );
        (node, peer)
    }

    #[tokio::test]
    async fn the_bootstrap_dials_are_started_once_and_not_again_while_the_round_runs() {
        let (mut node, _) = node_inviting_a_private_address();
        assert_eq!(pending_dials(&node), 0);

        node.dial_bootstrap();
        node.dial_bootstrap();

        assert_eq!(pending_dials(&node), 1);
    }

    #[tokio::test]
    async fn a_failed_bootstrap_dial_ends_its_round_so_the_next_one_starts() {
        let (mut node, peer) = node_inviting_a_private_address();
        let (events, _reported) = mpsc::unbounded_channel();
        let dials = node.bootstrap.tick();
        assert_eq!(dials.len(), 1);
        assert!(node.bootstrap.tick().is_empty(), "the round is in flight");

        node.on_swarm_event(
            SwarmEvent::OutgoingConnectionError {
                connection_id: dials[0].connection(),
                peer_id: Some(peer),
                error: libp2p::swarm::DialError::Aborted,
            },
            &events,
        );

        assert!(node.bootstrap.tick().is_empty(), "the round is settled");
        assert_eq!(node.bootstrap.tick().len(), 1);
    }

    #[test]
    fn a_listen_address_that_is_not_plain_tcp_is_warned_about() {
        for text in [
            "/ip4/0.0.0.0/udp/4001/quic-v1",
            "/ip6/::/udp/4001/quic-v1",
            "/ip4/0.0.0.0/udp/4001/quic",
            "/ip4/0.0.0.0/udp/4001",
        ] {
            assert!(!is_plain_tcp_listen(&address(text)), "{text} must warn");
        }
        for text in ["/ip4/0.0.0.0/tcp/4001", "/ip6/::/tcp/4001"] {
            assert!(is_plain_tcp_listen(&address(text)), "{text} must not warn");
        }
    }

    #[test]
    fn the_handshake_slot_time_is_five_seconds_on_every_transport() {
        // The threat model, section 2.9, computes from this timeout and the defaults of the
        // gate how many handshakes a second, from how many addresses, keep the slots full:
        // 26 from 16 on TCP ("Residual, half-open and established connections") and 52 from
        // 32 on QUIC ("Residual, QUIC listener turned on by its owner").
        let library = libp2p::quic::Config::new(&test_keypair()).handshake_timeout;
        assert_eq!(library, Duration::from_secs(5));
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        let limits = config.gate_limits().unwrap();
        assert_eq!(limits.handshake_timeout, library);
        assert_eq!(limits.max_pending_per_prefix, 8);
        let seconds = u32::try_from(limits.handshake_timeout.as_secs()).unwrap();
        for (slots, expected_slots, per_second, addresses) in [
            (limits.max_pending_incoming, 128, 26, 16),
            (limits.max_pending_quic, 256, 52, 32),
        ] {
            assert_eq!(slots, expected_slots);
            assert_eq!(slots.div_ceil(seconds), per_second);
            assert_eq!(slots.div_ceil(limits.max_pending_per_prefix), addresses);
        }
    }

    #[tokio::test]
    async fn a_new_listen_address_is_reported_with_the_peer_id_of_the_node() {
        let config =
            Config::try_parse_from(["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"]).unwrap();
        let (keypair, own) = test_node_identity();
        let mut node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap();
        let (events, mut reported) = mpsc::unbounded_channel();
        let new = address("/ip4/127.0.0.1/tcp/4001");

        node.on_swarm_event(
            SwarmEvent::NewListenAddr {
                listener_id: ListenerId::next(),
                address: new.clone(),
            },
            &events,
        );

        assert_eq!(
            reported.try_recv(),
            Ok(NodeEvent::Listening(
                new.with_p2p(node.local_peer_id()).unwrap()
            ))
        );
    }

    #[tokio::test]
    async fn an_expired_listen_address_is_reported_as_stopped_listening() {
        let config =
            Config::try_parse_from(["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"]).unwrap();
        let (keypair, own) = test_node_identity();
        let mut node = Node::with_registry(&config, &keypair, &own, &PortRegistry::new()).unwrap();
        let (events, mut reported) = mpsc::unbounded_channel();
        let expired = address("/ip4/127.0.0.1/tcp/4001");

        node.on_swarm_event(
            SwarmEvent::ExpiredListenAddr {
                listener_id: ListenerId::next(),
                address: expired.clone(),
            },
            &events,
        );

        assert_eq!(
            reported.try_recv(),
            Ok(NodeEvent::StoppedListening(
                expired.with_p2p(node.local_peer_id()).unwrap()
            ))
        );
    }

    #[tokio::test]
    async fn a_closed_listener_gives_its_port_back_and_is_reported_as_stopped_listening() {
        let config =
            Config::try_parse_from(["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"]).unwrap();
        let registry = PortRegistry::with_probe(Arc::new(FreeHost));
        let (keypair, own) = test_node_identity();
        let mut node = Node::with_registry(&config, &keypair, &own, &registry).unwrap();
        let (listener_id, lease) = node.port_leases.iter().next().unwrap();
        let (listener_id, port) = (*listener_id, lease.port());
        assert!(
            registry
                .claim(IpAddr::V4(Ipv4Addr::LOCALHOST), PortProtocol::Tcp, port)
                .is_err()
        );
        let (events, mut reported) = mpsc::unbounded_channel();
        let closed = address("/ip4/127.0.0.1/tcp/4001");

        node.on_swarm_event(
            SwarmEvent::ListenerClosed {
                listener_id,
                addresses: vec![closed.clone()],
                reason: Ok(()),
            },
            &events,
        );

        assert!(node.port_leases.is_empty());
        drop(
            registry
                .claim(IpAddr::V4(Ipv4Addr::LOCALHOST), PortProtocol::Tcp, port)
                .unwrap(),
        );
        assert_eq!(
            reported.try_recv(),
            Ok(NodeEvent::StoppedListening(
                closed.with_p2p(node.local_peer_id()).unwrap()
            ))
        );
    }
}
