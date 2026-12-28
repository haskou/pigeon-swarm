// SPDX-License-Identifier: AGPL-3.0-only
//! The swarm of a test client.
//!
//! A client of a public node is not a node: it has no proof of work and it never
//! opens the proof stream or Identify (ADR 0034 section 2.4, class "client").
//! [`ClientSwarm::client`] is the swarm of such a client: the request-response
//! and notify behaviours of the node with a plain key, so it asks and the node
//! serves it without a proof. [`ClientSwarm::node`] is the swarm of a node that a
//! test lists with `--peer`: the swarm of the node itself, which proves itself
//! on every connection it dials.

use std::time::Duration;

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId, SwarmBuilder,
    futures::StreamExt as _,
    identity::Keypair,
    request_response::{self, ProtocolSupport},
    swarm::{ConnectionId, DialError, NetworkBehaviour, Swarm, SwarmEvent},
    tcp, tls,
};
use pigeon_net::{
    directory::codec::{DirectoryCodec, protocol as directory_protocol},
    mailbox_v1::{MailboxV1Codec, protocol as mailbox_v1_protocol},
    notify::{NotifyBehaviour, NotifyEvent, NotifyRole},
    transport::{TransportWindows, transport_stream_limit},
};
use pigeon_node::{
    config::Config,
    connection_gate::GateConfig,
    node::{
        BehaviourEvent, NodeSwarm, ReadBudgets, SwarmProof, SwarmRelay, SwarmTimeouts,
        build_swarm_with_identity,
    },
    node_proof::GateEvent,
};

use super::{client_read_budget, fixture::NodeIdentity};

/// The stream cap of a test client: the largest the node accepts, so a client
/// never stops itself before the node's own cap is the one under test.
const CLIENT_STREAM_CAP: usize = 99;

/// The swarm of a node with `identity`, at the default proof policy and the
/// read budgets of a test client.
pub fn node_swarm(
    identity: &NodeIdentity,
    request_timeout: Duration,
    idle_connection_timeout: Duration,
    gate: GateConfig,
    max_streams_per_connection: usize,
) -> NodeSwarm {
    let timeouts = SwarmTimeouts {
        request: request_timeout,
        idle_connection: idle_connection_timeout,
    };
    let relay = SwarmRelay::default();
    relay_swarm(identity, timeouts, gate, max_streams_per_connection, relay)
}

/// Like [`node_swarm`], and with `relay` as its two sides of the circuit relay.
pub fn relay_swarm(
    identity: &NodeIdentity,
    timeouts: SwarmTimeouts,
    gate: GateConfig,
    max_streams_per_connection: usize,
    relay: SwarmRelay,
) -> NodeSwarm {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    build_swarm_with_identity(
        &identity.keypair,
        timeouts,
        gate,
        max_streams_per_connection,
        ReadBudgets {
            mailbox: client_read_budget(),
            directory: client_read_budget(),
        },
        SwarmProof {
            policy: config.node_proof_policy().unwrap(),
            own: identity.own.proof(),
        },
        relay,
    )
    .unwrap()
}

/// The behaviours of a client of a public node (ADR 0018 section 3.3, ADR 0036).
#[derive(NetworkBehaviour)]
pub struct ClientBehaviour {
    mailbox_v1: request_response::Behaviour<MailboxV1Codec>,
    directory: request_response::Behaviour<DirectoryCodec>,
    notify: NotifyBehaviour,
}

type MailboxV1Event = request_response::Event<
    <MailboxV1Codec as request_response::Codec>::Request,
    <MailboxV1Codec as request_response::Codec>::Response,
>;
type DirectoryEvent = request_response::Event<
    <DirectoryCodec as request_response::Codec>::Request,
    <DirectoryCodec as request_response::Codec>::Response,
>;

/// What a test client learns from its swarm.
#[derive(Debug)]
pub enum ClientEvent {
    /// A connection is up.
    Connected {
        /// The authenticated peer.
        peer: PeerId,
        /// The connection.
        connection: ConnectionId,
    },
    /// A dial failed.
    DialFailed,
    /// An event of `/pigeon/mailbox/1`.
    MailboxV1(MailboxV1Event),
    /// An event of `/pigeon/directory/0`.
    Directory(DirectoryEvent),
    /// An event of the notify protocols.
    Notify(NotifyEvent),
    /// Anything else.
    Other,
}

/// The swarm of a test client, with the calls of a `Swarm` that the tests use.
pub enum ClientSwarm {
    /// A client: no proof, no gate.
    Client(Box<Swarm<ClientBehaviour>>),
    /// A node: the swarm of the node itself.
    Node(Box<NodeSwarm>),
}

/// The event of a test client for `event`; `behaviour` translates the events
/// of the behaviours of this swarm.
fn translate<E>(event: SwarmEvent<E>, behaviour: impl FnOnce(E) -> ClientEvent) -> ClientEvent {
    match event {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            ..
        } => ClientEvent::Connected {
            peer: peer_id,
            connection: connection_id,
        },
        SwarmEvent::OutgoingConnectionError { .. } => ClientEvent::DialFailed,
        SwarmEvent::Behaviour(event) => behaviour(event),
        _ => ClientEvent::Other,
    }
}

impl ClientSwarm {
    /// A client with a key of its own and no proof.
    pub fn client(keypair: &Keypair, request_timeout: Duration) -> Self {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        let handshake_timeout = config.gate_limits().unwrap().handshake_timeout;
        let windows = TransportWindows::node(CLIENT_STREAM_CAP);
        let protocol_config = || {
            request_response::Config::default()
                .with_request_timeout(request_timeout)
                .with_max_concurrent_streams(CLIENT_STREAM_CAP)
        };
        let swarm = SwarmBuilder::with_existing_identity(keypair.clone())
            .with_tokio()
            .with_tcp(tcp::Config::default(), tls::Config::new, move || {
                windows.yamux()
            })
            .unwrap()
            .with_quic_config(move |config| windows.quic(config))
            .with_behaviour(|_| ClientBehaviour {
                mailbox_v1: request_response::Behaviour::with_codec(
                    MailboxV1Codec::new(client_read_budget()),
                    [(mailbox_v1_protocol(), ProtocolSupport::Full)],
                    protocol_config(),
                ),
                directory: request_response::Behaviour::with_codec(
                    DirectoryCodec::new(client_read_budget()),
                    [(directory_protocol(), ProtocolSupport::Full)],
                    protocol_config(),
                ),
                notify: NotifyBehaviour::new(NotifyRole::Client),
            })
            .unwrap()
            .with_swarm_config(|cfg| {
                cfg.with_idle_connection_timeout(Duration::from_secs(60))
                    .with_max_negotiating_inbound_streams(transport_stream_limit(CLIENT_STREAM_CAP))
            })
            .with_connection_timeout(handshake_timeout)
            .build();
        Self::Client(Box::new(swarm))
    }

    /// A node with `identity`, at the defaults of the configuration.
    pub fn node(identity: &NodeIdentity, request_timeout: Duration) -> Self {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        Self::Node(Box::new(node_swarm(
            identity,
            request_timeout,
            Duration::from_secs(60),
            config.gate_config().unwrap(),
            CLIENT_STREAM_CAP,
        )))
    }

    /// The `/pigeon/mailbox/1` behaviour.
    pub fn mailbox_v1(&mut self) -> &mut request_response::Behaviour<MailboxV1Codec> {
        match self {
            Self::Client(swarm) => &mut swarm.behaviour_mut().mailbox_v1,
            Self::Node(swarm) => &mut swarm.behaviour_mut().inner_mut().mailbox_v1,
        }
    }

    /// The `/pigeon/directory/0` behaviour.
    pub fn directory(&mut self) -> &mut request_response::Behaviour<DirectoryCodec> {
        match self {
            Self::Client(swarm) => &mut swarm.behaviour_mut().directory,
            Self::Node(swarm) => &mut swarm.behaviour_mut().inner_mut().directory,
        }
    }

    /// The notify behaviour.
    pub fn notify(&mut self) -> &mut NotifyBehaviour {
        match self {
            Self::Client(swarm) => &mut swarm.behaviour_mut().notify,
            Self::Node(swarm) => &mut swarm.behaviour_mut().inner_mut().notify,
        }
    }

    /// The next event of the swarm.
    pub async fn select_next_some(&mut self) -> ClientEvent {
        match self {
            Self::Client(swarm) => translate(swarm.select_next_some().await, |event| match event {
                ClientBehaviourEvent::MailboxV1(event) => ClientEvent::MailboxV1(event),
                ClientBehaviourEvent::Directory(event) => ClientEvent::Directory(event),
                ClientBehaviourEvent::Notify(event) => ClientEvent::Notify(event),
            }),
            Self::Node(swarm) => translate(swarm.select_next_some().await, |event| match event {
                GateEvent::Inner(BehaviourEvent::MailboxV1(event)) => ClientEvent::MailboxV1(event),
                GateEvent::Inner(BehaviourEvent::Directory(event)) => ClientEvent::Directory(event),
                GateEvent::Inner(BehaviourEvent::Notify(event)) => ClientEvent::Notify(event),
                _ => ClientEvent::Other,
            }),
        }
    }

    /// Dials `addr`.
    pub fn dial(&mut self, addr: Multiaddr) -> Result<(), DialError> {
        match self {
            Self::Client(swarm) => swarm.dial(addr),
            Self::Node(swarm) => swarm.dial(addr),
        }
    }

    /// The peer id of this swarm.
    pub fn local_peer_id(&self) -> &PeerId {
        match self {
            Self::Client(swarm) => swarm.local_peer_id(),
            Self::Node(swarm) => swarm.local_peer_id(),
        }
    }

    /// Whether there is a connection to `peer`.
    pub fn is_connected(&self, peer: &PeerId) -> bool {
        match self {
            Self::Client(swarm) => swarm.is_connected(peer),
            Self::Node(swarm) => swarm.is_connected(peer),
        }
    }
}
