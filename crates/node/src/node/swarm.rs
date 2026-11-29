// SPDX-License-Identifier: AGPL-3.0-only
//! Building the node's `libp2p` swarm: transports, behaviours and the errors
//! of building or starting it.
//!
//! **The transport receive windows are bounded here** (ADR 0021 section
//! 2.14). `yamux` credits [`STREAM_CREDIT_BYTES`]
//! to every inbound stream it accepts before `libp2p` has negotiated a protocol
//! on it, so the memory a connection can make the node hold in receive windows is
//! its stream count times that credit. The stream count is [`transport_stream_limit`]
//! (`V`), a function of `--max-streams-per-connection`: the node opens no request
//! stream of its own, so `V` is what the two protocols can hold at their caps and
//! the few streams of `identify`. A peer that opens stream `V + 1` is closed by
//! `yamux` (the whole connection, which only an attacker causes), the library
//! stops negotiating more than `V` inbound streams at once, `ping` is not
//! served (its stream would be held open for the whole connection by a peer that
//! withholds window), and QUIC gets the same windows.

use std::{sync::Arc, time::Duration};

use libp2p::{
    Multiaddr, Swarm, SwarmBuilder, identify,
    identity::Keypair,
    noise, quic,
    request_response::{self, ProtocolSupport},
    tcp, yamux,
};
use pigeon_net::{
    budget::ByteBudget,
    directory::codec::{DirectoryCodec, protocol as directory_protocol},
    mailbox_v1::{MailboxV1Codec, protocol as mailbox_v1_protocol},
};

use crate::{
    config::MAX_STREAMS_PER_CONNECTION,
    connection_gate::{ConnectionGate, GateLimits},
};

/// Protocol version announced by `identify`.
const IDENTIFY_PROTOCOL_VERSION: &str = "/pigeon/0";

/// The bytes `yamux` credits to every stream it accepts: 256 KiB, the initial
/// window of the `yamux` specification (`yamux::DEFAULT_CREDIT`), which the
/// vendored `yamux` also keeps as the most a stream window can reach
/// (`vendor/yamux/PIGEON-PATCH.md`, rule Y-W). QUIC gets the same figure for a
/// stream and for each stream of its connection window.
pub const STREAM_CREDIT_BYTES: u32 = 256 * 1024;

/// Streams of one connection that are not request streams of the two protocols:
/// the request `identify` sends the peer, the push it sends, and the same two
/// that the peer sends to the node (the node opens no request stream, and `ping`
/// is not served).
const IDENTIFY_STREAMS: usize = 4;

/// The most streams one connection may hold, `V`:
/// `--max-streams-per-connection` for each of the two request-response
/// protocols and `IDENTIFY_STREAMS`. 12 at the default of 4, 36 at 16, 202 at the
/// largest cap of 99. `yamux` closes a connection that opens stream `V + 1`,
/// and `V x` [`STREAM_CREDIT_BYTES`] is the most receive window a connection
/// holds.
#[must_use]
pub const fn transport_stream_limit(max_streams_per_connection: usize) -> usize {
    max_streams_per_connection
        .saturating_mul(2)
        .saturating_add(IDENTIFY_STREAMS)
}

/// The `yamux` configuration of the node: `stream_limit` streams, and with the
/// vendored `yamux` a connection window of `stream_limit x` [`STREAM_CREDIT_BYTES`],
/// which `set_max_num_streams` sets itself (the window follows the count, so no
/// window is set here and the order of the two calls cannot panic).
fn yamux_config(stream_limit: usize) -> yamux::Config {
    let mut config = yamux::Config::default();
    config.set_max_num_streams(stream_limit);
    config
}

/// `config` with the windows of the node: `stream_limit` concurrent streams, the
/// credit of `yamux` for each of them and for the connection `stream_limit`
/// credits. QUIC is off by default; an owner who
/// turns it on gets the same bound as TCP.
fn quic_config(mut config: quic::Config, stream_limit: usize) -> quic::Config {
    let limit = u32::try_from(stream_limit).unwrap_or(u32::MAX);
    config.max_concurrent_stream_limit = limit;
    config.max_stream_data = STREAM_CREDIT_BYTES;
    config.max_connection_data = limit.saturating_mul(STREAM_CREDIT_BYTES);
    config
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

    use super::{ConnectionGate, DirectoryCodec, MailboxV1Codec, identify, request_response};
    use libp2p::swarm::NetworkBehaviour;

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
        /// Address and protocol exchange. There is no `ping`: nothing consumes
        /// its events, and its inbound stream lives as long as the connection
        /// and holds a full window of a peer that withholds its own (ADR 0021 section
        /// 2.14, "transport windows").
        pub identify: identify::Behaviour,
    }
}

pub use behaviour::{Behaviour, BehaviourEvent};

/// Builds a swarm with a fresh, in-memory identity. The private key is never
/// written to disk or logged; the `PeerId` therefore changes at every start.
///
/// `request_timeout` bounds one mailbox request (up to a 256 KiB blob);
/// `idle_connection_timeout` is how long an idle connection is kept;
/// `gate_limits` caps connections (see [`crate::connection_gate`]);
/// `max_streams_per_connection` caps the request streams of one connection for
/// each of the two protocols separately (spec section 4.5, "Streams per
/// connection"): a stream over it is dropped before its request is read. All
/// four come from the validated [`Config`](crate::config::Config).
/// `mailbox_read_budget` and `directory_read_budget` are the budgets of request
/// bytes in flight that the codecs reserve from after the first byte of a
/// request (ADR 0021 section 2.14); they come from
/// `--mailbox-read-budget-mib` and `--directory-read-budget-mib`. The same cap
/// sets the transport stream limit ([`transport_stream_limit`]).
///
/// # Errors
/// [`NodeError::StreamCap`] when `max_streams_per_connection` is not in 1 to
/// [`MAX_STREAMS_PER_CONNECTION`]; [`NodeError::Build`] when a transport cannot
/// be initialized.
pub fn build_swarm(
    request_timeout: Duration,
    idle_connection_timeout: Duration,
    gate_limits: GateLimits,
    max_streams_per_connection: usize,
    mailbox_read_budget: Arc<ByteBudget>,
    directory_read_budget: Arc<ByteBudget>,
) -> Result<Swarm<Behaviour>, NodeError> {
    build_swarm_with_identity(
        Keypair::generate_ed25519(),
        request_timeout,
        idle_connection_timeout,
        gate_limits,
        max_streams_per_connection,
        mailbox_read_budget,
        directory_read_budget,
    )
}

/// Like [`build_swarm`] with a given identity. A test that must know a node's
/// `PeerId` before it starts (two nodes that list each other) needs this;
/// the node binary always uses a fresh identity.
///
/// # Errors
/// [`NodeError::StreamCap`] when `max_streams_per_connection` is not in 1 to
/// [`MAX_STREAMS_PER_CONNECTION`]; [`NodeError::Build`] when a transport cannot
/// be initialized.
pub fn build_swarm_with_identity(
    keypair: Keypair,
    request_timeout: Duration,
    idle_connection_timeout: Duration,
    gate_limits: GateLimits,
    max_streams_per_connection: usize,
    mailbox_read_budget: Arc<ByteBudget>,
    directory_read_budget: Arc<ByteBudget>,
) -> Result<Swarm<Behaviour>, NodeError> {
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
    // One value for each behaviour: the library counts the streams of a
    // behaviour on its own, and a cap summed over both would need a handler of
    // our own. The node opens no stream, so the count is inbound streams.
    let protocol_config = || {
        request_response::Config::default()
            .with_request_timeout(request_timeout)
            .with_max_concurrent_streams(max_streams_per_connection)
    };
    let stream_limit = transport_stream_limit(max_streams_per_connection);
    let swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, move || {
            yamux_config(stream_limit)
        })
        .map_err(NodeError::build)?
        .with_quic_config(move |config| quic_config(config, stream_limit))
        .with_behaviour(|key| Behaviour {
            gate: ConnectionGate::new(gate_limits),
            // `with_codec`, not `new`: the mailbox codec has no `Default`, so a
            // swarm cannot be built that reads requests without a budget.
            mailbox_v1: request_response::Behaviour::with_codec(
                MailboxV1Codec::new(mailbox_read_budget),
                [(mailbox_v1_protocol(), ProtocolSupport::Full)],
                protocol_config(),
            ),
            // `with_codec`, not `new`, for the same reason.
            directory: request_response::Behaviour::with_codec(
                DirectoryCodec::new(directory_read_budget),
                [(directory_protocol(), ProtocolSupport::Full)],
                protocol_config(),
            ),
            identify: identify::Behaviour::new(
                identify::Config::new(IDENTIFY_PROTOCOL_VERSION.to_owned(), key.public())
                    .with_agent_version(format!("pigeon-node/{}", env!("CARGO_PKG_VERSION"))),
            ),
        })
        .map_err(NodeError::build)?
        // The library negotiates at most 128 inbound streams at once and leaves
        // the others unread in its buffer of 256: at
        // the largest caps `V` is above 128, so a valid request could wait behind
        // stalled negotiations that the limit already admits.
        .with_swarm_config(|cfg| {
            cfg.with_idle_connection_timeout(idle_connection_timeout)
                .with_max_negotiating_inbound_streams(stream_limit)
        })
        .build();
    Ok(swarm)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use clap::Parser as _;
    use pigeon_platform::error_chain::chain_text;

    use super::*;
    use crate::config::Config;

    fn limits() -> GateLimits {
        Config::try_parse_from(["pigeon-node"])
            .unwrap()
            .gate_limits()
            .unwrap()
    }

    fn built_with(cap: usize) -> Result<Swarm<Behaviour>, NodeError> {
        build_swarm(
            Duration::from_secs(30),
            Duration::from_secs(60),
            limits(),
            cap,
            ByteBudget::new(1 << 20),
            ByteBudget::new(1 << 20),
        )
    }

    fn built_with_identity(cap: usize) -> Result<Swarm<Behaviour>, NodeError> {
        build_swarm_with_identity(
            Keypair::generate_ed25519(),
            Duration::from_secs(30),
            Duration::from_secs(60),
            limits(),
            cap,
            ByteBudget::new(1 << 20),
            ByteBudget::new(1 << 20),
        )
    }

    #[tokio::test]
    async fn a_stream_cap_of_zero_is_refused_with_a_typed_error() {
        assert!(matches!(
            built_with(0),
            Err(NodeError::StreamCap { cap: 0 })
        ));
        assert!(matches!(
            built_with_identity(0),
            Err(NodeError::StreamCap { cap: 0 })
        ));
    }

    #[tokio::test]
    async fn a_stream_cap_of_one_hundred_the_library_default_is_refused() {
        assert!(matches!(
            built_with(100),
            Err(NodeError::StreamCap { cap: 100 })
        ));
        assert!(matches!(
            built_with_identity(100),
            Err(NodeError::StreamCap { cap: 100 })
        ));
        assert!(matches!(
            built_with(usize::MAX),
            Err(NodeError::StreamCap { cap: usize::MAX })
        ));
    }

    #[tokio::test]
    async fn a_stream_cap_of_one_and_of_ninety_nine_build_a_swarm() {
        assert!(built_with(1).is_ok());
        assert!(built_with_identity(99).is_ok());
    }

    #[test]
    fn a_build_failure_names_itself_and_leaves_the_cause_to_the_source() {
        let error = NodeError::build(std::io::Error::other("no transport"));
        assert_eq!(error.to_string(), "cannot build the libp2p swarm");
        assert_eq!(error.source().unwrap().to_string(), "no transport");
        assert_eq!(
            chain_text(&error),
            "cannot build the libp2p swarm: no transport"
        );
    }

    #[test]
    fn a_listen_failure_names_the_address_and_leaves_the_transport_error_to_the_source() {
        let addr: Multiaddr = "/ip4/127.0.0.1/udp/9".parse().unwrap();
        let reason = libp2p::TransportError::MultiaddrNotSupported(addr.clone());
        let expected = reason.to_string();
        let error = NodeError::Listen {
            addr: addr.clone(),
            reason,
        };
        assert_eq!(error.to_string(), format!("cannot listen on {addr}"));
        assert_eq!(error.source().unwrap().to_string(), expected);
    }

    #[test]
    fn the_refusal_names_the_range_and_the_value() {
        assert_eq!(
            NodeError::StreamCap { cap: 100 }.to_string(),
            "the cap on request streams per connection must be 1 to 99, not 100"
        );
    }

    #[test]
    fn the_stream_limit_follows_the_stream_cap() {
        // Two protocols at the cap, and the four streams of `identify`.
        assert_eq!(transport_stream_limit(16), 36);
        assert_eq!(transport_stream_limit(99), 202);
        assert_eq!(transport_stream_limit(1), 6);
        // Saturating, never wrapping: a value no validated cap reaches.
        assert_eq!(transport_stream_limit(usize::MAX), usize::MAX);
    }

    #[test]
    fn the_yamux_configuration_builds_for_every_cap_in_the_order_that_cannot_panic() {
        // `set_max_num_streams` sets the connection window with the count, so
        // there is no second call to put in the wrong order; a panic here would be
        // the window below the credits of the streams (`vendor/yamux`, rule Y-W).
        for cap in 1..=99 {
            let _ = yamux_config(transport_stream_limit(cap));
        }
    }

    #[test]
    fn the_stream_credit_is_the_yamux_default() {
        assert_eq!(
            u64::from(STREAM_CREDIT_BYTES),
            u64::from(::yamux::DEFAULT_CREDIT)
        );
    }

    #[test]
    fn the_quic_windows_follow_the_stream_limit() {
        let keypair = Keypair::generate_ed25519();
        for cap in [1, 16, 99] {
            let limit = transport_stream_limit(cap);
            let config = quic_config(quic::Config::new(&keypair), limit);
            let limit = u32::try_from(limit).unwrap();
            assert_eq!(config.max_concurrent_stream_limit, limit, "cap {cap}");
            assert_eq!(config.max_stream_data, 256 * 1024, "cap {cap}");
            assert_eq!(
                config.max_connection_data,
                limit * 256 * 1024,
                "cap {cap}: the connection window is the stream limit times the credit"
            );
        }
        // At the largest cap the connection window is 202 x 256 KiB, 50.5 MiB,
        // against the 15 MB and 256 streams of the library default.
        let largest = quic_config(quic::Config::new(&keypair), transport_stream_limit(99));
        assert_eq!(largest.max_connection_data, 202 * 256 * 1024);
    }
}
