// SPDX-License-Identifier: AGPL-3.0-only
//! The node: one `libp2p` swarm (TCP, and QUIC when its owner lists a QUIC address, with Noise
//! and Yamux) with the mailbox (`/pigeon/mailbox/1`) and directory request-response protocols
//! and `identify`. There is no `ping` (ADR 0021 section 2.14, `swarm`). `/pigeon/mailbox/0` is
//! retired: the swarm does not register its protocol id, so a dial to it fails as an
//! unsupported protocol.
//!
//! Public network only; private networks are separate (ADR 0026). The node forwards nothing to
//! its peers: a write reaches a mailbox only through the verified `Put` of `/pigeon/mailbox/1`,
//! and replication of blobs with their proofs is the swarm card's (ADR 0021 section 2.11).
//!
//! The default listen address is TCP only: the QUIC transport stays built in, but it listens
//! only on an address the owner passes to `--listen`, and the node then warns once at start
//! (spec section 4.5, "Residual, QUIC listener turned on by its owner").

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId,
    core::transport::ListenerId,
    futures::StreamExt as _,
    identify, request_response,
    swarm::{ConnectionId, SwarmEvent},
};
use pigeon_crypto::node_pow::{OWN_DIFFICULTY, verify_node_proof};
use pigeon_net::{
    budget::ByteBudget,
    directory::codec::{DirectoryAnswer, DirectoryNodeRequest},
};
use tokio::sync::mpsc;

use crate::{
    bootstrap::Bootstrap,
    config::{Config, PeerAddr},
    directory::{DirectoryService, Requester},
    identity::{
        NodeKeypair,
        proof::{OwnProof, grind_target},
    },
    mailbox_v1::{MailboxV1Service, replica::ReplicaPeers},
    node_proof::{ConnectionClass, GateEvent},
    notify::{ConnectionClasses, NotifyServing, RequestClass},
    peer_cache::PeerCache,
    port_registry::{PortLease, PortRegistry},
    registry::rate::RegisterLimiter,
};

mod directory_budget;
mod directory_jobs;
mod drop_summary;
mod listen_port;
mod mailbox_budget;
mod mailbox_jobs;
mod mailbox_v1_events;
mod notify_events;
mod request_policy;
mod response_budget;
mod swarm;

use directory_jobs::{DirectoryJobs, Finished};
use drop_summary::{Protocol, SUMMARY_INTERVAL};
use mailbox_jobs::MailboxJobs;
use request_policy::RequestPolicy;
pub use swarm::{
    Behaviour, BehaviourEvent, NodeError, NodeSwarm, ReadBudgets, SwarmProof,
    build_swarm_with_identity,
};

/// What a running node reports to its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// A listen address is active; it ends in `/p2p/<peer-id>`.
    Listening(Multiaddr),
    /// A listen address is no longer active (same form as `Listening`).
    StoppedListening(Multiaddr),
    /// A connection to a peer is up.
    PeerConnected(PeerId),
    /// The last connection to a peer is gone.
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
    connected: HashSet<PeerId>,
    /// The peer cache, the addresses of the invitation the node was started
    /// with, and the rounds of dials that join them (ADR 0010).
    bootstrap: Bootstrap,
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

/// Whether `address` is plain TCP: an IP address followed by a TCP port and
/// nothing else. Everything else (QUIC `quic-v1`, `quic` draft 29, a bare UDP
/// address) is a UDP surface, which the node warns about (spec section 4.5).
fn is_plain_tcp_listen(address: &Multiaddr) -> bool {
    use libp2p::multiaddr::Protocol;
    matches!(
        address.iter().collect::<Vec<_>>().as_slice(),
        [Protocol::Ip4(_) | Protocol::Ip6(_), Protocol::Tcp(_)]
    )
}

/// Warns once for every listen address that is not plain TCP. A QUIC Initial
/// costs the node an ECDHE and a signature before any limit, from any spoofed
/// source (spec section 4.5), so an owner who turns it on is told. Called once
/// at start, never per connection: no network input writes this line. The line
/// holds the owner's own address and no secret.
fn warn_about_udp_listeners(addresses: &[Multiaddr]) {
    for address in addresses
        .iter()
        .filter(|address| !is_plain_tcp_listen(address))
    {
        tracing::warn!(
            "QUIC listener on {address}: every incoming QUIC handshake costs this node an ECDHE \
             and a signature before any limit; see docs/guide/node.md, QUIC listener"
        );
    }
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
        let mut swarm = build_swarm_with_identity(
            identity,
            config.request_timeout(),
            config.idle_connection_timeout(),
            gate.clone(),
            config.streams_per_connection_cap(),
            ReadBudgets {
                mailbox: ByteBudget::new(budgets.read_bytes()),
                directory: ByteBudget::new(directory_budgets.read_bytes()),
            },
            proof,
        )?;
        warn_about_udp_listeners(&config.listen);
        let mut port_leases = HashMap::new();
        for addr in &config.listen {
            let (addr, lease) = listen_port::reserve(registry, port_range, addr)?;
            let listener = swarm
                .listen_on(addr.clone())
                .map_err(|reason| NodeError::Listen { addr, reason })?;
            if let Some(lease) = lease {
                port_leases.insert(listener, lease);
            }
        }
        Ok(Self {
            swarm,
            peers: config.peers.clone(),
            replica_peers: ReplicaPeers::from_configured(
                config.peers.iter().map(|peer| peer.peer_id),
            ),
            redial_interval: config.redial_interval(),
            request_policy: RequestPolicy::new(config, &gate.limits),
            directory: DirectoryJobs::none(job_bound, &directory_budgets),
            mailbox_jobs: MailboxJobs::none(&mailbox_limits, &budgets, register_limiter),
            notify: None,
            classes: ConnectionClasses::default(),
            connected: HashSet::new(),
            bootstrap: Bootstrap::idle(
                config.dial_policy(),
                gate.limits.handshake_timeout + proof.policy.deadline,
            ),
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
    #[must_use]
    pub const fn bootstrap(&self) -> &Bootstrap {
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
        self.mailbox_jobs.serve(service);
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
                _ = redial.tick() => {
                    self.dial_missing_peers();
                    self.dial_bootstrap();
                }
                _ = summary.tick() => self.flush_summaries(),
                event = self.swarm.select_next_some() => self.on_swarm_event(event, &events),
                Some(finished) = self.directory.next_finished() => self.send_directory_answer(finished),
                Some(finished) = self.mailbox_jobs.next_finished() => self.send_mailbox_answer(finished),
            }
        }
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
        self.mailbox_jobs.sweep(Instant::now());
    }

    /// The class of `connection`, which the gate around the behaviours decided.
    fn class_of(&self, connection: ConnectionId) -> Option<ConnectionClass> {
        self.swarm.behaviour().class_of(connection)
    }

    /// `address` in the form the node reports: ending in `/p2p/<own peer id>`.
    fn with_local_peer_id(&self, address: Multiaddr) -> Multiaddr {
        address
            .clone()
            .with_p2p(self.local_peer_id())
            .unwrap_or(address)
    }

    fn dial_missing_peers(&mut self) {
        for peer in &self.peers {
            if self.connected.contains(&peer.peer_id) {
                continue;
            }
            if let Err(err) = self.swarm.dial(peer.addr.clone()) {
                // Includes "dial already in progress"; the next tick retries.
                tracing::debug!(peer_id = %peer.peer_id, %err, "dial not started");
            }
        }
    }

    /// The dials of the bootstrap rounds of this tick (cache, then invitation)
    /// and of its test dials. `--peer` dials are not among them.
    fn dial_bootstrap(&mut self) {
        for dial in self.bootstrap.tick() {
            let connection = dial.connection();
            if let Err(err) = self.swarm.dial(dial.into_options()) {
                tracing::debug!(%err, "bootstrap dial not started");
                self.bootstrap.dial_not_started(connection);
            }
        }
    }

    /// Tells the owner how many peers are authenticated, when that changed.
    fn report_authenticated(changed: Option<u32>, events: &mpsc::UnboundedSender<NodeEvent>) {
        if let Some(count) = changed {
            let _ = events.send(NodeEvent::AuthenticatedPeers(count));
        }
    }

    /// An event of the gate or of the gated behaviours.
    fn on_gated_event(
        &mut self,
        event: GateEvent<BehaviourEvent>,
        events: &mpsc::UnboundedSender<NodeEvent>,
    ) {
        match event {
            GateEvent::NodeVerified { connection, .. } => {
                let changed = self.bootstrap.node_verified(connection);
                Self::report_authenticated(changed, events);
            }
            GateEvent::Inner(BehaviourEvent::MailboxV1(event)) => self.on_mailbox_v1_event(event),
            GateEvent::Inner(BehaviourEvent::Directory(event)) => self.on_directory_event(event),
            GateEvent::Inner(BehaviourEvent::Notify(event)) => self.on_notify_event(event),
            GateEvent::Inner(BehaviourEvent::Identify(identify::Event::Received {
                connection_id,
                peer_id,
                info,
            })) => {
                tracing::debug!(%peer_id, agent = ?info.agent_version, "identified");
                let changed = self.bootstrap.identified(connection_id, peer_id, &info);
                Self::report_authenticated(changed, events);
            }
            GateEvent::Inner(BehaviourEvent::Identify(_) | BehaviourEvent::Gate(_)) => {}
        }
    }

    #[expect(clippy::cognitive_complexity, reason = "one arm per event, 47/25")]
    fn on_swarm_event(
        &mut self,
        event: SwarmEvent<GateEvent<BehaviourEvent>>,
        events: &mpsc::UnboundedSender<NodeEvent>,
    ) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                let full = self.with_local_peer_id(address);
                tracing::info!(addr = %full, "listening");
                let _ = events.send(NodeEvent::Listening(full));
            }
            SwarmEvent::ExpiredListenAddr { address, .. } => {
                let full = self.with_local_peer_id(address);
                tracing::warn!(addr = %full, "listen address expired");
                let _ = events.send(NodeEvent::StoppedListening(full));
            }
            SwarmEvent::ListenerClosed {
                listener_id,
                addresses,
                ..
            } => {
                // The pair goes back to the registry, so the port can be taken again
                // (a QUIC listener turned off, networks design section 4.2.3 rule 9).
                self.port_leases.remove(&listener_id);
                for address in addresses {
                    let full = self.with_local_peer_id(address);
                    tracing::warn!(addr = %full, "listener closed");
                    let _ = events.send(NodeEvent::StoppedListening(full));
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                tracing::info!(%peer_id, "connected");
                self.request_policy
                    .connection_opened(connection_id, &endpoint);
                self.bootstrap.opened(connection_id, peer_id, &endpoint);
                if self.connected.insert(peer_id) {
                    let _ = events.send(NodeEvent::PeerConnected(peer_id));
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                self.request_policy.connection_closed(connection_id);
                self.classes.forget(connection_id);
                let changed = self.bootstrap.closed(connection_id);
                Self::report_authenticated(changed, events);
                if num_established == 0 {
                    tracing::info!(%peer_id, "disconnected");
                    self.connected.remove(&peer_id);
                    let _ = events.send(NodeEvent::PeerDisconnected(peer_id));
                }
            }
            SwarmEvent::OutgoingConnectionError {
                connection_id,
                peer_id,
                error,
            } => {
                tracing::debug!(?peer_id, %error, "outgoing connection failed");
                self.bootstrap.dial_failed(connection_id);
            }
            SwarmEvent::Behaviour(event) => self.on_gated_event(event, events),
            _ => {}
        }
    }

    /// A request of `/pigeon/directory/0`. It spends one token of its
    /// connection like a mailbox request (ADR 0014 section 2.1); over the rate
    /// or the read budget it is dropped unanswered, before any store access or
    /// signature check.
    fn on_directory_event(
        &mut self,
        event: request_response::Event<DirectoryNodeRequest, DirectoryAnswer>,
    ) {
        use request_response::{Event, Message};
        match event {
            Event::Message {
                peer,
                connection_id,
                message:
                    Message::Request {
                        request, channel, ..
                    },
            } => {
                let class = self.class_of(connection_id);
                if !self
                    .request_policy
                    .admits(&peer, connection_id, Protocol::Directory, class)
                {
                    return;
                }
                match request {
                    DirectoryNodeRequest::Wire { request, reserve } => {
                        self.classes.note(connection_id, RequestClass::Named);
                        let requester = Requester {
                            source: self.request_policy.source_of(connection_id),
                            at: std::time::Instant::now(),
                        };
                        self.directory.start(requester, request, reserve, channel);
                    }
                    DirectoryNodeRequest::OverBudget => {
                        // Dropped with the channel, no bytes; counted, never logged.
                        if self.directory.serves() {
                            self.directory.read_over_budget();
                        }
                    }
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound directory request failed");
            }
            Event::Message { .. } | Event::OutboundFailure { .. } | Event::ResponseSent { .. } => {}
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

    fn send_directory_answer(&mut self, finished: Finished) {
        // As for the mailbox: the reserve goes into the codec with the answer.
        let (channel, answer, slot) = finished.into_answer();
        // A request dropped by a full verification gate has no answer: the
        // channel is dropped, which ends the stream with no bytes (spec 4.5). No
        // log line: a flood must not also flood the log.
        if let Some(answer) = answer {
            // Counted, not logged: a peer can make this happen with every
            // request it sends.
            self.request_policy.send_answer(
                Protocol::Directory,
                &mut self.swarm.behaviour_mut().inner_mut().directory,
                channel,
                answer,
            );
        }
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
        // The row of the threat model 2.9 ("Residual, QUIC listener turned on by
        // its owner") computes its 26 spoofed Initials a second and its 16 source
        // addresses from this timeout and the defaults of the gate. The default
        // of the setting is the QUIC hold of the library, so the QUIC hold is the
        // same as before and the TCP hold is halved.
        let library = libp2p::quic::Config::new(&test_keypair()).handshake_timeout;
        assert_eq!(library, Duration::from_secs(5));
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        let limits = config.gate_limits().unwrap();
        assert_eq!(limits.handshake_timeout, library);
        assert_eq!(limits.max_pending_incoming, 128);
        assert_eq!(limits.max_pending_per_prefix, 8);
        let timeout_ms = u32::try_from(limits.handshake_timeout.as_millis()).unwrap();
        let per_second = (limits.max_pending_incoming * 1000 + timeout_ms / 2) / timeout_ms;
        assert_eq!(per_second, 26);
        assert_eq!(
            limits
                .max_pending_incoming
                .div_ceil(limits.max_pending_per_prefix),
            16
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
