// SPDX-License-Identifier: AGPL-3.0-only
//! Which mailbox requests the node serves, by rate (PS-128): the request
//! limiter, the source prefixes it groups by, and the peers exempt from it.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use libp2p::{PeerId, core::ConnectedPoint, swarm::ConnectionId};

use crate::{
    config::Config,
    connection_gate::{GateLimits, PrefixLengths, SourcePrefix},
    request_limiter::RequestLimiter,
};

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
    /// The source prefix each open connection came from, as the gate cut it: the
    /// "requester" of the one-time prekey limits (ADR 0014 section 2.7).
    sources: HashMap<ConnectionId, SourcePrefix>,
}

impl RequestPolicy {
    /// The policy of a node configured by `config` with `gate_limits`.
    pub(super) fn new(config: &Config, gate_limits: &GateLimits) -> Self {
        Self {
            limiter: RequestLimiter::new(config.request_rate(), config.parking_limits()),
            prefixes: gate_limits.prefixes,
            exempt_peers: config.peers.iter().map(|peer| peer.peer_id).collect(),
            sources: HashMap::new(),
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
        if let Some(prefix) = source {
            self.sources.insert(connection, prefix);
        }
        self.limiter.open(connection, source, Instant::now());
    }

    /// The source prefix `connection` came from; `None` for a connection we
    /// dialed or an address with no IP component (such a requester is never
    /// given a one-time prekey, ADR 0014 section 2.7).
    pub(super) fn source_of(&self, connection: ConnectionId) -> Option<SourcePrefix> {
        self.sources.get(&connection).copied()
    }

    /// Parks or drops the bucket of a connection that closed.
    pub(super) fn connection_closed(&mut self, connection: ConnectionId) {
        self.sources.remove(&connection);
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

    /// How many request buckets of closed connections are kept (tests).
    #[cfg(test)]
    fn parked_buckets(&self) -> usize {
        self.limiter.parked_buckets()
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    /// A policy of a node started with `extra` flags.
    fn policy(extra: &[&str]) -> RequestPolicy {
        let mut arguments = vec!["pigeon-node"];
        arguments.extend_from_slice(extra);
        let config = Config::try_parse_from(arguments).unwrap();
        let gate_limits = config.gate_limits().unwrap();
        RequestPolicy::new(&config, &gate_limits)
    }

    /// An incoming connection from the IPv4 address `10.0.0.<host>`, cut by the
    /// gate's default prefix lengths.
    fn incoming(host: u8) -> ConnectedPoint {
        ConnectedPoint::Listener {
            local_addr: "/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
            send_back_addr: format!("/ip4/10.0.0.{host}/tcp/50000").parse().unwrap(),
        }
    }

    fn connection(n: usize) -> ConnectionId {
        ConnectionId::new_unchecked(n)
    }

    /// Opens an incoming connection from `10.0.0.<host>` and spends its whole
    /// burst as a peer that is not configured.
    fn open_and_drain(policy: &mut RequestPolicy, host: u8) -> ConnectionId {
        let id = connection(usize::from(host));
        policy.connection_opened(id, &incoming(host));
        let peer = PeerId::random();
        for _ in 0..20 {
            assert!(policy.admits(&peer, id));
        }
        id
    }

    #[test]
    fn the_policy_evicts_at_the_parked_flag_not_at_the_incoming_total() {
        // Four prefixes close with a drained bucket. The incoming total is 2
        // and the parked total 3: the store holds three, not two.
        let mut policy = policy(&[
            "--max-incoming-connections",
            "2",
            "--max-connections-per-peer",
            "2",
            "--max-incoming-per-prefix",
            "2",
            "--max-parked-request-buckets",
            "3",
        ]);
        let opened: Vec<ConnectionId> = (1..=4)
            .map(|host| open_and_drain(&mut policy, host))
            .collect();
        for id in opened {
            policy.connection_closed(id);
        }
        assert_eq!(policy.parked_buckets(), 3);
    }

    #[test]
    fn a_configured_peer_is_served_while_the_burst_is_withheld() {
        let configured = PeerId::random();
        let address = format!("/ip4/10.9.9.9/tcp/1/p2p/{configured}");
        let mut policy = policy(&[
            "--peer",
            &address,
            "--max-incoming-connections",
            "1",
            "--max-connections-per-peer",
            "1",
            "--max-incoming-per-prefix",
            "1",
            "--max-parked-request-buckets",
            "1",
        ]);
        // One drained bucket fills the store, so the next prefix starts empty.
        let first = open_and_drain(&mut policy, 1);
        policy.connection_closed(first);
        assert_eq!(policy.parked_buckets(), 1);
        let second = connection(2);
        policy.connection_opened(second, &incoming(2));
        // An empty bucket earns ten requests a second: it cannot serve 100.
        for _ in 0..100 {
            assert!(policy.admits(&configured, second));
        }
    }
}
