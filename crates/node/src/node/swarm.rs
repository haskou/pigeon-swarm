// SPDX-License-Identifier: AGPL-3.0-only
//! Building the node's `libp2p` swarm: transports, behaviours and the errors
//! of building or starting it.
//!
//! **The transport receive windows are bounded here** (ADR 0021 section
//! 2.14). `yamux` credits `STREAM_CREDIT_BYTES` (256 KiB) to every inbound
//! stream it accepts before `libp2p` has negotiated a protocol on it, so the
//! memory a connection can make the node hold in receive windows is its stream
//! count times that credit. The stream count is `transport_stream_limit` (`V`),
//! a function of `--max-streams-per-connection`, and `TransportWindows::node`
//! sets it for `yamux` and for QUIC; all of them live in `pigeon_net::transport`.
//! `yamux` refuses stream `V + 1` with a go-away (an honest peer closes the
//! connection, one that ignores it keeps `V` streams), the library stops
//! negotiating more than `V` inbound streams at once, `ping` is not served (its
//! stream would be held open for the whole connection by a peer that withholds
//! window), and QUIC gets the same windows.

use std::{
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use libp2p::{
    Multiaddr, Swarm, SwarmBuilder, identify, relay as circuit_relay,
    request_response::{self, ProtocolSupport},
    swarm::behaviour::toggle::Toggle,
    tcp, tls,
};
use pigeon_crypto::node_pow::NodeProof;
use pigeon_net::{
    budget::ByteBudget,
    bulk::{BulkBehaviour, BulkLimits},
    directory::codec::{DirectoryCodec, protocol as directory_protocol},
    forwarding::protocol as forwarding_protocol,
    mailbox_v1::{MailboxV1Codec, protocol as mailbox_v1_protocol},
    notify::{NotifyBehaviour, NotifyRole},
    relayed::{CircuitLimits, CircuitUpgrade, circuit_yamux},
    transport::{TransportWindows, transport_stream_limit},
};

use crate::{
    config::{MAX_STREAMS_PER_CONNECTION, NodeProofPolicy},
    connection_gate::{ConnectionGate, GateConfig},
    identity::NodeKeypair,
    node_proof::NodeProofGate,
    port_registry::PortError,
    punch::{PunchRules, Punching},
    relay::server::RelayServer,
};

/// Protocol version announced by `identify`.
pub(crate) const IDENTIFY_PROTOCOL_VERSION: &str = "/pigeon/0";

/// The name and version of the program that `identify` announces.
pub(crate) fn agent_version() -> String {
    format!("pigeon-node/{}", env!("CARGO_PKG_VERSION"))
}

/// Failure to build or start the node.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// The swarm could not be built: a limit of the configuration is out of
    /// its range, or a transport or behaviour refused to start. The cause is
    /// the source.
    #[error("cannot build the libp2p swarm")]
    Build(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The cap on request streams per connection is outside 1 to
    /// [`MAX_STREAMS_PER_CONNECTION`]. 0 would refuse every request and 100 is
    /// the library default that the cap exists to replace (spec section 4.5,
    /// "Streams per connection").
    #[error(
        "the cap on request streams per connection must be 1 to {MAX_STREAMS_PER_CONNECTION}, not {cap}"
    )]
    StreamCap {
        /// The value that was refused.
        cap: usize,
    },
    /// The port registry refused the port of a listen address: another listener
    /// of this node holds it, another process holds it, or no port of the range
    /// is free.
    #[error("cannot reserve the port of {addr}")]
    Port {
        /// The address whose port was refused.
        addr: Multiaddr,
        /// The refusal of the registry, which names the protocol and the port.
        #[source]
        reason: PortError,
    },
    /// The own proof of work does not verify for the key of the node at the
    /// difficulty the node grinds at, so no peer would take this node.
    #[error("the proof of work of the node does not verify for its key")]
    OwnProof(#[source] pigeon_crypto::node_pow::ProofRefusal),
    /// A listen address could not be used.
    #[error("cannot listen on {addr}")]
    Listen {
        /// The address that failed.
        addr: Multiaddr,
        /// Why the transport refused it.
        #[source]
        reason: libp2p::TransportError<std::io::Error>,
    },
}

impl NodeError {
    /// The build failure whose source is `cause`.
    pub(crate) fn build(cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Build(Box::new(cause))
    }
}

/// Holds `Behaviour` apart because `#[derive(NetworkBehaviour)]` also emits a
/// public `BehaviourEvent` enum with undocumented variants, and a lint level
/// cannot be set on generated siblings from the struct; it is scoped to this
/// module so `missing_docs` stays denied everywhere else.
mod behaviour {
    #![allow(missing_docs)]

    use super::{
        BulkBehaviour, ConnectionGate, DirectoryCodec, MailboxV1Codec, NotifyBehaviour, Punching,
        Toggle, identify, request_response,
    };
    use libp2p::{relay, swarm::NetworkBehaviour};

    /// The behaviours of the node.
    #[derive(NetworkBehaviour)]
    pub struct Behaviour {
        /// Connection limits. First, so that a refused connection reaches no
        /// other behaviour.
        pub gate: ConnectionGate,
        /// `/pigeon/mailbox/1` (ADR 0021 section 2.12).
        pub mailbox_v1: request_response::Behaviour<MailboxV1Codec>,
        /// `/pigeon/directory/0` (ADR 0014).
        pub directory: request_response::Behaviour<DirectoryCodec>,
        /// `/pigeon/mailbox-notify/1` and `/pigeon/intro-notify/1` (ADR 0036).
        /// It counts a connection's notify streams before a byte is read; the
        /// node serves them (`crate::notify`).
        pub notify: NotifyBehaviour,
        /// The bulk streams: the forwarding between nodes (ADR 0040) and the blocks of
        /// objects (ADR 0009 section 2.8). The gate offers them on a connection of the
        /// node class only. The streams that a relay needs are paid from the bulk places
        /// of their connection too.
        pub bulk: BulkBehaviour,
        /// Address and protocol exchange. There is no `ping`: nothing consumes
        /// its events, and its inbound stream lives as long as the connection
        /// and holds a full window of a peer that withholds its own (ADR 0021 section
        /// 2.14, "transport windows").
        pub identify: identify::Behaviour,
        /// The circuit relay, on a node that runs one (networks design section 4.3.5).
        pub relay: Toggle<relay::Behaviour>,
        /// The other side of it: this node asks relays and is reached through them.
        pub relay_client: relay::client::Behaviour,
        /// Turns a connection through a relay into a direct one.
        pub punch: Punching,
    }
}

pub use behaviour::{Behaviour, BehaviourEvent};

/// The swarm of the node: its behaviours behind the gate that decides the
/// class of each connection (ADR 0034 section 2.4).
pub type NodeSwarm = Swarm<NodeProofGate<Behaviour>>;

/// The budgets of request bytes in flight that the codecs reserve from after
/// the first byte of a request (ADR 0021 section 2.14): `--mailbox-read-budget-mib`
/// and `--directory-read-budget-mib`.
pub struct ReadBudgets {
    /// The budget of `/pigeon/mailbox/1`.
    pub mailbox: Arc<ByteBudget>,
    /// The budget of `/pigeon/directory/0`.
    pub directory: Arc<ByteBudget>,
}

/// What the gate needs to hold a proof exchange: what the node requires of its
/// peers and the deadline, and the proof it sends in return.
#[derive(Debug, Clone, Copy)]
pub struct SwarmProof {
    /// The accepted difficulty and the deadline (ADR 0034 sections 2.4, 2.7).
    pub policy: NodeProofPolicy,
    /// This node's own proof, verified for its key.
    pub own: NodeProof,
}

/// The two times of a swarm that come from the configuration as they are.
#[derive(Debug, Clone, Copy)]
pub struct SwarmTimeouts {
    /// The bound on one mailbox request (up to a 256 KiB blob).
    pub request: Duration,
    /// How long an idle connection is kept.
    pub idle_connection: Duration,
}

/// The two sides of the circuit relay in one swarm.
#[derive(Clone, Debug, Default)]
pub struct SwarmRelay {
    /// The relay that this node runs for others, if any. It offers its protocol once the
    /// swarm has an external address.
    pub server: Option<RelayServer>,
    /// What one connection of this node through a relay may cost.
    pub circuits: CircuitLimits,
    /// Grows by every byte of the connections of this node through relays.
    pub relayed_bytes: Arc<AtomicU64>,
    /// What a peer behind a relay may ask of this node to get a direct connection.
    pub punch: PunchRules,
}

/// Builds a swarm with the key of `identity`, the one copy that
/// `NodeKeypair::for_swarm` hands out (ADR 0031 section 5.5 requirement 3). The
/// builder drops its own copy when it returns, and the swarm keeps the `PeerId`.
///
/// `timeouts` are the times of a request and of an idle connection;
/// `gate` caps connections and names the configured peers that hold the reserve
/// of established slots (see [`crate::connection_gate`]); its handshake timeout
/// ends a connection that has not finished its handshake, on TCP and on QUIC;
/// `max_streams_per_connection` caps the request streams of one connection for
/// each of the two protocols separately (spec section 4.5, "Streams per
/// connection"): a stream over it is dropped before its request is read. All
/// three come from the validated [`Config`](crate::config::Config).
/// `budgets` are the budgets of request bytes in flight that the codecs reserve
/// from after the first byte of a request (ADR 0021 section 2.14). The same cap
/// sets the transport stream limit (`pigeon_net::transport::transport_stream_limit`).
/// `proof` is what the gate around the behaviours needs: no stream of a node
/// protocol opens on a connection before a proof verified on it (ADR 0034
/// section 2.4). `relay` is what the swarm needs as a circuit relay and as a node that is
/// reached through one: such a connection has a security handshake and limits of its own.
///
/// # Errors
/// [`NodeError::StreamCap`] when `max_streams_per_connection` is not in 1 to
/// [`MAX_STREAMS_PER_CONNECTION`]; [`NodeError::Build`] when a transport cannot
/// be initialized, the relay library refuses a limit or so many connections need more
/// bulk streams than a node holds.
pub fn build_swarm_with_identity(
    identity: &NodeKeypair,
    timeouts: SwarmTimeouts,
    gate: GateConfig,
    max_streams_per_connection: usize,
    budgets: ReadBudgets,
    proof: SwarmProof,
    relay: SwarmRelay,
) -> Result<NodeSwarm, NodeError> {
    // `Config::validate` refuses the same values at start; a caller of this
    // function that did not come through `Config` is refused here, so no code
    // path can restore the library default of 100 or a cap of 0.
    if !usize::try_from(MAX_STREAMS_PER_CONNECTION)
        .is_ok_and(|largest| (1..=largest).contains(&max_streams_per_connection))
    {
        return Err(NodeError::StreamCap {
            cap: max_streams_per_connection,
        });
    }
    let relay_server = relay
        .server
        .map(RelayServer::into_config)
        .transpose()
        .map_err(NodeError::build)?;
    let (circuits, relayed_bytes) = (relay.circuits, relay.relayed_bytes);
    let punch_rules = relay.punch;
    let bulk_limits = BulkLimits::for_node(
        usize::try_from(gate.limits.max_established_incoming).unwrap_or(usize::MAX),
        max_streams_per_connection,
    )
    .map_err(NodeError::build)?;
    // One value for each behaviour: the library counts the streams of a
    // behaviour on its own, and a cap summed over both would need a handler of
    // our own. The node opens no request stream, so the count is inbound streams.
    let protocol_config = || {
        request_response::Config::default()
            .with_request_timeout(timeouts.request)
            .with_max_concurrent_streams(max_streams_per_connection)
    };
    let stream_limit = transport_stream_limit(max_streams_per_connection);
    let windows = TransportWindows::node(max_streams_per_connection);
    let handshake_timeout = gate.limits.handshake_timeout;
    let max_waiting_quic = gate.max_waiting_quic;
    let swarm = SwarmBuilder::with_existing_identity(identity.for_swarm())
        .with_tokio()
        .with_tcp(tcp::Config::default(), tls::Config::new, move || {
            windows.yamux()
        })
        .map_err(NodeError::build)?
        .with_quic_config(move |config| {
            let mut config = windows.quic(config);
            // One timeout for both transports: each has handshake slots, and a silent
            // connection holds one of them for this long.
            config.handshake_timeout = handshake_timeout;
            config.max_incoming = Some(max_waiting_quic);
            // A source shows that it receives at its address before the node pays for
            // its handshake (ADR 0003 section 3.3.1, E2). A decision, not a setting.
            config.retry_unvalidated_sources = true;
            config
        })
        .with_relay_client(
            move |key: &libp2p::identity::Keypair| {
                CircuitUpgrade::new(key, circuits, relayed_bytes)
            },
            circuit_yamux,
        )
        .map_err(NodeError::build)?
        .with_behaviour(|key, relay_client| {
            NodeProofGate::new(
                Behaviour {
                    gate: ConnectionGate::from_config(gate),
                    // `with_codec`, not `new`: the mailbox codec has no `Default`, so a
                    // swarm cannot be built that reads requests without a budget.
                    mailbox_v1: request_response::Behaviour::with_codec(
                        MailboxV1Codec::new(budgets.mailbox),
                        [(mailbox_v1_protocol(), ProtocolSupport::Full)],
                        protocol_config(),
                    ),
                    // `with_codec`, not `new`, for the same reason.
                    directory: request_response::Behaviour::with_codec(
                        DirectoryCodec::new(budgets.directory),
                        [(directory_protocol(), ProtocolSupport::Full)],
                        protocol_config(),
                    ),
                    notify: NotifyBehaviour::new(NotifyRole::Node),
                    bulk: BulkBehaviour::new(vec![forwarding_protocol()], bulk_limits)
                        .telling_when_full(forwarding_protocol()),
                    // The signed peer record is what a peer that dials this node
                    // checks before it caches it (networks design section 4.3.1
                    // item 1): a plain public key would prove nothing to it.
                    identify: identify::Behaviour::new(
                        identify::Config::new_with_signed_peer_record(
                            IDENTIFY_PROTOCOL_VERSION.to_owned(),
                            key,
                        )
                        .with_agent_version(agent_version())
                        // With its cache, `identify` adds the addresses that a peer announced
                        // to the dials of that peer, and the relay client dials a relay with
                        // such additions.
                        .with_cache_size(0),
                    ),
                    relay: Toggle::from(relay_server.map(|config| {
                        circuit_relay::Behaviour::new(key.public().to_peer_id(), config)
                    })),
                    relay_client,
                    punch: Punching::new(key.public().to_peer_id(), punch_rules),
                },
                proof.policy,
                proof.own,
            )
        })
        .map_err(NodeError::build)?
        // The library negotiates at most 128 inbound streams at once and leaves
        // the others unread in its buffer of 256: at
        // the largest caps `V` is above 128, so a valid request could wait behind
        // stalled negotiations that the limit already admits.
        .with_swarm_config(|cfg| {
            cfg.with_idle_connection_timeout(timeouts.idle_connection)
                .with_max_negotiating_inbound_streams(stream_limit)
        })
        // The library wraps the whole transport, TCP and QUIC, in a timeout on the
        // setup of every connection, 10 s unless it is set here; the setup covers the
        // connect, the security handshake and the muxer upgrade.
        .with_connection_timeout(handshake_timeout)
        .build();
    Ok(swarm)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};

    use super::*;
    use crate::{
        config::Config,
        identity::{proof::test_vectors::FAST_252, test_node_keypair},
    };

    fn limits() -> GateConfig {
        Config::try_parse_from(["pigeon-node"])
            .unwrap()
            .gate_config()
            .unwrap()
    }

    /// A policy of the defaults and a floor proof of a fast key: the swarm holds
    /// the proof it is given; the node checks it against its own key.
    fn proof() -> SwarmProof {
        SwarmProof {
            policy: Config::try_parse_from(["pigeon-node"])
                .unwrap()
                .node_proof_policy()
                .unwrap(),
            own: verify_node_proof(
                &FAST_252.public,
                &FAST_252.floor_proof(),
                PowDifficulty::FLOOR,
            )
            .unwrap(),
        }
    }

    fn built_with_identity(cap: usize) -> Result<NodeSwarm, NodeError> {
        build_swarm_with_identity(
            &test_node_keypair(),
            SwarmTimeouts {
                request: Duration::from_secs(30),
                idle_connection: Duration::from_secs(60),
            },
            limits(),
            cap,
            ReadBudgets {
                mailbox: ByteBudget::new(1 << 20),
                directory: ByteBudget::new(1 << 20),
            },
            proof(),
            SwarmRelay::default(),
        )
    }

    #[tokio::test]
    async fn a_stream_cap_of_zero_is_refused_with_a_typed_error() {
        assert!(matches!(
            built_with_identity(0),
            Err(NodeError::StreamCap { cap: 0 })
        ));
    }

    #[tokio::test]
    async fn a_stream_cap_of_one_hundred_the_library_default_is_refused() {
        assert!(matches!(
            built_with_identity(100),
            Err(NodeError::StreamCap { cap: 100 })
        ));
        assert!(matches!(
            built_with_identity(usize::MAX),
            Err(NodeError::StreamCap { cap: usize::MAX })
        ));
    }

    #[tokio::test]
    async fn a_stream_cap_of_one_and_of_ninety_nine_build_a_swarm() {
        assert!(built_with_identity(1).is_ok());
        assert!(built_with_identity(99).is_ok());
    }

    #[test]
    fn the_refusal_names_the_range_and_the_value() {
        assert_eq!(
            NodeError::StreamCap { cap: 100 }.to_string(),
            "the cap on request streams per connection must be 1 to 99, not 100"
        );
    }
}
