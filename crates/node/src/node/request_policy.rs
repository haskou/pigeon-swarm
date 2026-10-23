// SPDX-License-Identifier: AGPL-3.0-only
//! Which mailbox requests the node serves, by rate (PS-128): the request
//! limiter, the source prefixes it groups by, and the peers exempt from it.

use std::collections::HashSet;
use std::time::Instant;

use libp2p::{PeerId, core::ConnectedPoint, swarm::ConnectionId};

use crate::{
    config::Config,
    connection_gate::{GateLimits, PrefixLengths},
    request_limiter::{ParkingLimits, RequestLimiter},
};

/// A connection count from the gate limits as a `usize`. A count that does not
/// fit saturates, which only widens the parking bound to its maximum.
fn gate_share(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// The request-rate rules of one node.
pub(super) struct RequestPolicy {
    /// How fast each connection may send mailbox requests.
    limiter: RequestLimiter,
    /// How the source prefix of an incoming connection is cut; the limiter
    /// parks the bucket of a closed connection under it.
    prefixes: PrefixLengths,
    /// The peers named by `--peer`: their requests skip the request rate
    /// (user decision 2026-10-23), so replica `Put`s between configured nodes
    /// are not lost. They stay bound by the connection limits.
    exempt_peers: HashSet<PeerId>,
}

impl RequestPolicy {
    /// The policy of a node configured by `config` with `gate_limits`.
    pub(super) fn new(config: &Config, gate_limits: &GateLimits) -> Self {
        Self {
            limiter: RequestLimiter::new(
                config.request_rate(),
                ParkingLimits {
                    per_prefix: gate_share(gate_limits.max_incoming_per_prefix),
                    total: gate_share(gate_limits.max_established_incoming),
                },
            ),
            prefixes: gate_limits.prefixes,
            exempt_peers: config.peers.iter().map(|peer| peer.peer_id).collect(),
        }
    }

    /// Starts the request bucket of a new connection. An incoming connection
    /// is grouped by the prefix of the address it came from; one we dialed has
    /// no source to group by.
    pub(super) fn connection_opened(
        &mut self,
        connection: ConnectionId,
        endpoint: &ConnectedPoint,
    ) {
        let source = match endpoint {
            ConnectedPoint::Listener { send_back_addr, .. } => {
                self.prefixes.of_multiaddr(send_back_addr)
            }
            ConnectedPoint::Dialer { .. } => None,
        };
        self.limiter.open(connection, source, Instant::now());
    }

    /// Parks or drops the bucket of a connection that closed.
    pub(super) fn connection_closed(&mut self, connection: ConnectionId) {
        self.limiter.close(connection, Instant::now());
    }

    /// Spends one request of the connection's allowance. `false` means the
    /// connection is over its rate and the request is not served. A configured
    /// peer (`--peer`), authenticated by the handshake, is never over its rate.
    pub(super) fn admits(&mut self, peer: &PeerId, connection: ConnectionId) -> bool {
        if self.exempt_peers.contains(peer) {
            return true;
        }
        let allowed = self.limiter.allow(connection, Instant::now());
        if !allowed {
            tracing::debug!(%peer, "request dropped: the connection is over its rate");
        }
        allowed
    }
}
