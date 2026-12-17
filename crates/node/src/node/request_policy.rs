// SPDX-License-Identifier: AGPL-3.0-only
//! Which mailbox requests the node serves, by rate: the request
//! limiter, the source prefixes it groups by, and the peers exempt from it.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use libp2p::{PeerId, core::ConnectedPoint, request_response, swarm::ConnectionId};

use super::drop_summary::{DropSummary, Protocol};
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
    /// The peers named by `--peer`: their requests skip the request rate,
    /// so replica `Put`s between configured nodes
    /// are not lost. They stay bound by the connection limits.
    exempt_peers: HashSet<PeerId>,
    /// The source prefix each open connection came from, as the gate cut it: the
    /// "requester" of the one-time prekey limits (ADR 0014 section 2.7).
    sources: HashMap<ConnectionId, SourcePrefix>,
    /// Requests dropped for their rate and answers lost to a requester that
    /// went away, counted per protocol and written once a minute.
    dropped: DropSummary,
}

impl RequestPolicy {
    /// The policy of a node configured by `config` with `gate_limits`.
    pub(super) fn new(config: &Config, gate_limits: &GateLimits) -> Self {
        Self {
            limiter: RequestLimiter::new(config.request_rate(), config.parking_limits()),
            prefixes: gate_limits.prefixes,
            exempt_peers: config.peers.iter().map(|peer| peer.peer_id).collect(),
            sources: HashMap::new(),
            dropped: DropSummary::new(),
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
    /// connection is over its rate and the request is not served; it is counted
    /// under `protocol` and written in the next summary line, never alone. A
    /// configured peer (`--peer`), authenticated by the handshake, is never
    /// over its rate.
    pub(super) fn admits(
        &mut self,
        peer: &PeerId,
        connection: ConnectionId,
        protocol: Protocol,
    ) -> bool {
        let allowed = self.spend(peer, connection);
        if !allowed {
            self.dropped.over_rate(protocol);
        }
        allowed
    }

    /// Spends one token of the connection's bucket and says whether there was
    /// one, without counting a drop: a notify stream over the rate is dropped
    /// unread, and the connection that sends them pays in the same bucket as
    /// its requests (ADR 0036 rule 3 item 3). A configured peer has no limit.
    pub(super) fn spend(&mut self, peer: &PeerId, connection: ConnectionId) -> bool {
        self.exempt_peers.contains(peer) || self.limiter.allow(connection, Instant::now())
    }

    /// Sends an answer and counts it when the requester went away (see
    /// [`DropSummary::send_answer`], the only sender of the node).
    pub(super) fn send_answer<C>(
        &mut self,
        protocol: Protocol,
        behaviour: &mut request_response::Behaviour<C>,
        channel: request_response::ResponseChannel<C::Response>,
        response: C::Response,
    ) where
        C: request_response::Codec + Send + Clone + 'static,
    {
        self.dropped
            .send_answer(protocol, behaviour, channel, response);
    }

    /// Writes the summary line of every protocol that counted something and
    /// starts the counts again (every `SUMMARY_INTERVAL`, and when the node stops).
    pub(super) fn flush_summary(&mut self) {
        self.dropped.flush();
    }

    /// How many request buckets of closed connections are kept (tests).
    #[cfg(test)]
    fn parked_buckets(&self) -> usize {
        self.limiter.parked_buckets()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_support::parse;
    use crate::logging::{subscriber, test_support::Capture};

    /// A policy of a node started with `extra` flags.
    fn policy(extra: &[&str]) -> RequestPolicy {
        let config = parse(extra);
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
            assert!(policy.admits(&peer, id, Protocol::MailboxV1));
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
            assert!(policy.admits(&configured, second, Protocol::MailboxV1));
        }
    }

    #[test]
    fn a_flood_over_the_rate_writes_no_line_per_drop_and_one_summary_with_the_count() {
        let mut policy = policy(&[]);
        let id = open_and_drain(&mut policy, 1);
        let peer = PeerId::random();
        let capture = Capture::default();
        // `trace` shows every level: the old line was a `debug` line per drop.
        tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), || {
            for _ in 0..500 {
                assert!(!policy.admits(&peer, id, Protocol::Directory));
            }
        });
        assert_eq!(capture.text(), "", "a drop wrote a line of its own");
        tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
            policy.flush_summary();
        });
        let output = capture.text();
        assert_eq!(output.lines().count(), 1, "{output}");
        assert!(output.contains("directory/0"), "{output}");
        assert!(output.contains("dropped_over_rate=500"), "{output}");
    }

    #[test]
    fn a_request_of_a_configured_peer_is_never_counted_as_dropped() {
        let configured = PeerId::random();
        let address = format!("/ip4/10.9.9.9/tcp/1/p2p/{configured}");
        let mut policy = policy(&["--peer", &address]);
        let id = connection(1);
        policy.connection_opened(id, &incoming(1));
        for _ in 0..100 {
            assert!(policy.admits(&configured, id, Protocol::MailboxV1));
        }
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), || {
            policy.flush_summary();
        });
        assert_eq!(capture.text(), "");
    }
}
