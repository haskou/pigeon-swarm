// SPDX-License-Identifier: AGPL-3.0-only
//! Building the node's `libp2p` swarm: transports, behaviours and the errors
//! of building or starting it.

use std::time::Duration;

use libp2p::{
    Multiaddr, Swarm, SwarmBuilder, identify,
    identity::Keypair,
    noise, ping,
    request_response::{self, ProtocolSupport},
    tcp, yamux,
};

use crate::{
    codec::{MailboxCodec, protocol},
    codec_v1::{MailboxV1Codec, protocol as mailbox_v1_protocol},
    connection_gate::{ConnectionGate, GateLimits},
    directory::{DirectoryCodec, protocol as directory_protocol},
};

/// Protocol version announced by `identify`.
const IDENTIFY_PROTOCOL_VERSION: &str = "/pigeon/0";

/// Failure to build or start the node.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// The swarm could not be built.
    #[error("cannot build the libp2p swarm: {0}")]
    Build(String),
    /// A listen address could not be used.
    #[error("cannot listen on {addr}: {reason}")]
    Listen {
        /// The address that failed.
        addr: Multiaddr,
        /// Why.
        reason: String,
    },
}

/// Holds `Behaviour` apart because `#[derive(NetworkBehaviour)]` also emits a
/// public `BehaviourEvent` enum with undocumented variants, and a lint level
/// cannot be set on generated siblings from the struct; it is scoped to this
/// module so `missing_docs` stays denied everywhere else (PS-111).
mod behaviour {
    #![allow(missing_docs)]

    use super::{
        ConnectionGate, DirectoryCodec, MailboxCodec, MailboxV1Codec, identify, ping,
        request_response,
    };
    use libp2p::swarm::NetworkBehaviour;

    /// The behaviours of the node.
    #[derive(NetworkBehaviour)]
    pub struct Behaviour {
        /// Connection limits. First, so that a refused connection reaches no
        /// other behaviour (PS-128).
        pub gate: ConnectionGate,
        /// `/pigeon/mailbox/0`.
        pub mailbox: request_response::Behaviour<MailboxCodec>,
        /// `/pigeon/mailbox/1` (ADR 0021 section 2.12).
        pub mailbox_v1: request_response::Behaviour<MailboxV1Codec>,
        /// `/pigeon/directory/0` (ADR 0014).
        pub directory: request_response::Behaviour<DirectoryCodec>,
        /// Address and protocol exchange.
        pub identify: identify::Behaviour,
        /// Liveness.
        pub ping: ping::Behaviour,
    }
}

pub use behaviour::{Behaviour, BehaviourEvent};

/// Builds a swarm with a fresh, in-memory identity. The private key is never
/// written to disk or logged; the `PeerId` therefore changes at every start.
///
/// `request_timeout` bounds one mailbox request (up to a 256 KiB blob);
/// `idle_connection_timeout` is how long an idle connection is kept;
/// `gate_limits` caps connections (see [`crate::connection_gate`]). All three
/// come from the validated [`Config`](crate::config::Config).
///
/// # Errors
/// [`NodeError::Build`] when a transport cannot be initialized.
pub fn build_swarm(
    request_timeout: Duration,
    idle_connection_timeout: Duration,
    gate_limits: GateLimits,
) -> Result<Swarm<Behaviour>, NodeError> {
    build_swarm_with_identity(
        Keypair::generate_ed25519(),
        request_timeout,
        idle_connection_timeout,
        gate_limits,
    )
}

/// Like [`build_swarm`] with a given identity. A test that must know a node's
/// `PeerId` before it starts (two nodes that list each other) needs this;
/// the node binary always uses a fresh identity.
///
/// # Errors
/// [`NodeError::Build`] when a transport cannot be initialized.
pub fn build_swarm_with_identity(
    keypair: Keypair,
    request_timeout: Duration,
    idle_connection_timeout: Duration,
    gate_limits: GateLimits,
) -> Result<Swarm<Behaviour>, NodeError> {
    let build = |err: &dyn std::fmt::Display| NodeError::Build(err.to_string());
    let swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|err| build(&err))?
        .with_quic()
        .with_behaviour(|key| Behaviour {
            gate: ConnectionGate::new(gate_limits),
            mailbox: request_response::Behaviour::new(
                [(protocol(), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(request_timeout),
            ),
            mailbox_v1: request_response::Behaviour::new(
                [(mailbox_v1_protocol(), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(request_timeout),
            ),
            directory: request_response::Behaviour::new(
                [(directory_protocol(), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(request_timeout),
            ),
            identify: identify::Behaviour::new(
                identify::Config::new(IDENTIFY_PROTOCOL_VERSION.to_owned(), key.public())
                    .with_agent_version(format!("pigeon-node/{}", env!("CARGO_PKG_VERSION"))),
            ),
            ping: ping::Behaviour::default(),
        })
        .map_err(|err| build(&err))?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(idle_connection_timeout))
        .build();
    Ok(swarm)
}
