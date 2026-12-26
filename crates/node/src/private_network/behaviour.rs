// SPDX-License-Identifier: AGPL-3.0-only
//! The behaviours of the instance of one private network.

#![expect(
    missing_docs,
    reason = "the derive emits a public event enum with undocumented variants, and a lint level \
              cannot be set on it from the struct"
)]

use libp2p::{identify, identity::PublicKey, swarm::NetworkBehaviour};

use super::DenyGate;
use crate::connection_gate::{ConnectionGate, GateConfig};

/// The behaviours of the instance of one private network. It serves no protocol
/// but `identify`.
///
/// No field adds an address to a dial, so the deny gate sees every address that
/// the instance dials.
#[derive(NetworkBehaviour)]
pub struct PrivateBehaviour {
    /// Which connections may exist at all. First, so that a connection it denies
    /// reaches no other field (ADR 0003 section 3.3, rule 1).
    pub deny: DenyGate,
    /// How many connections may exist. Second, so that a refused connection
    /// reaches no protocol.
    pub limits: ConnectionGate,
    /// Address and protocol exchange.
    pub identify: identify::Behaviour,
}

impl PrivateBehaviour {
    /// The behaviours of an instance with the public key `public_key` under the
    /// connection limits of `gate`.
    #[must_use]
    pub fn new(public_key: PublicKey, gate: GateConfig) -> Self {
        Self {
            deny: DenyGate::new(),
            limits: ConnectionGate::new(gate.limits, gate.configured_peers),
            identify: identify::Behaviour::new(
                identify::Config::new(
                    crate::node::IDENTIFY_PROTOCOL_VERSION.to_owned(),
                    public_key,
                )
                .with_agent_version(crate::node::agent_version())
                // The listen addresses name the other networks of the host.
                .with_hide_listen_addrs(true)
                // With its cache, `identify` adds the addresses that a peer
                // announced to the dials of that peer.
                .with_cache_size(0),
            ),
        }
    }
}

#[cfg(test)]
mod tests;
