// SPDX-License-Identifier: AGPL-3.0-only
//! The node: one `libp2p` swarm (TCP and QUIC, Noise, Yamux) with the mailbox
//! (`/pigeon/mailbox/0` and `/1`) and directory request-response protocols,
//! `identify` and `ping`.
//!
//! Public network only (PS-015); private networks are under ADR PS-073. The
//! node forwards nothing to its peers: a write reaches a mailbox only through
//! the verified `Put` of `/pigeon/mailbox/1`, and replication of blobs with
//! their proofs is the swarm card's (ADR 0021 section 2.11).

use std::{collections::HashSet, sync::Arc, time::Duration};

use libp2p::{
    Multiaddr, PeerId, Swarm, futures::StreamExt as _, identify, identity::Keypair,
    request_response, swarm::SwarmEvent,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::mailbox::{Request, Response};
use tokio::sync::mpsc;

use crate::{
    auth::MailboxAuth,
    config::{Config, PeerAddr},
    directory::{DirectoryService, Requester},
    mailbox_v1::{MailboxV1Service, replica::ReplicaPeers},
    service::MailboxService,
    store::MailboxStore,
};

mod directory_jobs;
mod mailbox_v1_events;
mod request_policy;
mod swarm;

use directory_jobs::{DirectoryJobs, Finished};
use request_policy::RequestPolicy;
pub use swarm::{Behaviour, BehaviourEvent, NodeError, build_swarm, build_swarm_with_identity};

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
}

/// A node ready to run.
pub struct Node {
    swarm: Swarm<Behaviour>,
    service: MailboxService,
    peers: Vec<PeerAddr>,
    /// The peers that get replica treatment on `/pigeon/mailbox/1` (ADR 0021
    /// section 2.5): the `--peer`s.
    replica_peers: ReplicaPeers,
    redial_interval: Duration,
    /// The request-rate rules (PS-128).
    request_policy: RequestPolicy,
    /// The directory service, when this node serves one (PS-353).
    directory: DirectoryJobs,
    /// The `/pigeon/mailbox/1` service, when this node serves one (PS-527).
    mailbox_v1: Option<MailboxV1Service>,
    connected: HashSet<PeerId>,
}

impl Node {
    /// Builds the swarm and starts listening on every configured address.
    ///
    /// # Errors
    /// [`NodeError`] when the swarm cannot be built or an address cannot be used.
    pub fn new(
        config: &Config,
        store: Arc<dyn MailboxStore>,
        auth: Arc<dyn MailboxAuth>,
    ) -> Result<Self, NodeError> {
        Self::with_identity(config, store, auth, Keypair::generate_ed25519())
    }

    /// Like [`Node::new`] with a given identity (see [`build_swarm_with_identity`]).
    ///
    /// # Errors
    /// [`NodeError`] when the swarm cannot be built or an address cannot be used.
    pub fn with_identity(
        config: &Config,
        store: Arc<dyn MailboxStore>,
        auth: Arc<dyn MailboxAuth>,
        keypair: Keypair,
    ) -> Result<Self, NodeError> {
        let gate_limits = config
            .gate_limits()
            .map_err(|err| NodeError::Build(err.to_string()))?;
        let mut swarm = build_swarm_with_identity(
            keypair,
            config.request_timeout(),
            config.idle_connection_timeout(),
            gate_limits,
        )?;
        for addr in &config.listen {
            swarm
                .listen_on(addr.clone())
                .map_err(|err| NodeError::Listen {
                    addr: addr.clone(),
                    reason: err.to_string(),
                })?;
        }
        let service = MailboxService::new(store, auth, *swarm.local_peer_id());
        Ok(Self {
            swarm,
            service,
            peers: config.peers.clone(),
            replica_peers: ReplicaPeers::from_configured(
                config.peers.iter().map(|peer| peer.peer_id),
            ),
            redial_interval: config.redial_interval(),
            request_policy: RequestPolicy::new(config, &gate_limits),
            directory: DirectoryJobs::none(),
            mailbox_v1: None,
            connected: HashSet::new(),
        })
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
        self.mailbox_v1 = Some(service);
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
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                _ = redial.tick() => self.dial_missing_peers(),
                event = self.swarm.select_next_some() => self.on_swarm_event(event, &events),
                Some(finished) = self.directory.next_finished() => self.send_directory_answer(finished),
            }
        }
        tracing::info!("node stopped");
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

    fn on_swarm_event(
        &mut self,
        event: SwarmEvent<BehaviourEvent>,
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
            SwarmEvent::ListenerClosed { addresses, .. } => {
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
                if num_established == 0 {
                    tracing::info!(%peer_id, "disconnected");
                    self.connected.remove(&peer_id);
                    let _ = events.send(NodeEvent::PeerDisconnected(peer_id));
                }
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                tracing::debug!(?peer_id, %error, "outgoing connection failed");
            }
            SwarmEvent::Behaviour(BehaviourEvent::Mailbox(event)) => self.on_mailbox_event(event),
            SwarmEvent::Behaviour(BehaviourEvent::MailboxV1(event)) => {
                self.on_mailbox_v1_event(event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Directory(event)) => {
                self.on_directory_event(event);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                tracing::debug!(%peer_id, agent = %info.agent_version, "identified");
            }
            _ => {}
        }
    }

    /// A request of `/pigeon/mailbox/0`: answered by the refusing service and
    /// never forwarded.
    fn on_mailbox_event(&mut self, event: request_response::Event<Request, Response>) {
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
                if !self.request_policy.admits(&peer, connection_id) {
                    // Dropping the channel ends the stream without an answer:
                    // no store access, no signature check, no challenge.
                    return;
                }
                let response = self.service.handle(&peer, request);
                if self
                    .swarm
                    .behaviour_mut()
                    .mailbox
                    .send_response(channel, response)
                    .is_err()
                {
                    tracing::warn!(%peer, "response not sent: the requester went away");
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound request failed");
            }
            Event::Message { .. } | Event::OutboundFailure { .. } | Event::ResponseSent { .. } => {}
        }
    }

    /// A request of `/pigeon/directory/0`. It spends one token of its
    /// connection like a mailbox request (ADR 0014 section 2.1); over the rate
    /// it is dropped unanswered, before any store access or signature check.
    fn on_directory_event(
        &mut self,
        event: request_response::Event<DirectoryRequest, DirectoryResponse>,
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
                if !self.request_policy.admits(&peer, connection_id) {
                    return;
                }
                let requester = Requester {
                    source: self.request_policy.source_of(connection_id),
                    at: std::time::Instant::now(),
                };
                self.directory.start(requester, request, channel);
            }
            Event::InboundFailure { peer, error, .. } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound directory request failed");
            }
            Event::Message { .. } | Event::OutboundFailure { .. } | Event::ResponseSent { .. } => {}
        }
    }

    fn send_directory_answer(&mut self, finished: Finished) {
        let sent = self
            .swarm
            .behaviour_mut()
            .directory
            .send_response(finished.channel, finished.response);
        if sent.is_err() {
            tracing::warn!("directory response not sent: the requester went away");
        }
    }
}
