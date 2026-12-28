// SPDX-License-Identifier: AGPL-3.0-only
//! Which mailbox requests the node serves, by rate: the request
//! limiter, the source prefixes it groups by, and the peers exempt from it.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use libp2p::{PeerId, core::ConnectedPoint, request_response, swarm::ConnectionId};

use super::drop_summary::{DropSummary, Protocol};
use crate::{
    config::Config,
    connection_gate::{GateLimits, OpenedBy, PrefixLengths, SourceKeys},
    node_proof::ConnectionClass,
    request_limiter::RequestLimiter,
};

/// The request-rate rules of one node.
pub(super) struct RequestPolicy {
    /// How fast each connection may send mailbox requests.
    limiter: RequestLimiter,
    /// How the source prefix of an incoming connection is cut; the limiter
    /// parks the bucket of a closed connection under it.
    prefixes: PrefixLengths,
    /// The peers named by `--peer`: their requests skip the request rate on a
    /// connection of the node class, so replica `Put`s between configured nodes
    /// are not lost. They stay bound by the connection limits.
    exempt_peers: HashSet<PeerId>,
    /// The keys of the source each open connection came from, cut once here and carried
    /// to every limiter keyed on the source prefix (ADR 0021 section 2.0): its base
    /// prefix is the "requester" of the one-time prekey limits (ADR 0014 section 2.7).
    sources: HashMap<ConnectionId, SourceKeys>,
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
    /// is grouped by the prefix of the address it came from, and one that a peer
    /// made us open by the address we dialed; one we chose to dial has no source.
    pub(super) fn connection_opened(
        &mut self,
        connection: ConnectionId,
        endpoint: &ConnectedPoint,
    ) {
        let source = match OpenedBy::of(endpoint) {
            OpenedBy::Peer { source } => self.prefixes.keys_of_multiaddr(source),
            OpenedBy::ThisNode { .. } => None,
        };
        if let Some(keys) = source {
            self.sources.insert(connection, keys);
        }
        self.limiter.open(connection, source, Instant::now());
    }

    /// The keys of the source `connection` came from; `None` for a connection we
    /// chose to dial or an address with no IP component (such a requester is never
    /// given a one-time prekey, ADR 0014 section 2.7).
    pub(super) fn source_of(&self, connection: ConnectionId) -> Option<SourceKeys> {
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
    /// configured peer (`--peer`) on a connection of the node class, where a
    /// proof of work verified, is never over its rate.
    pub(super) fn admits(
        &mut self,
        peer: &PeerId,
        connection: ConnectionId,
        protocol: Protocol,
        class: Option<ConnectionClass>,
    ) -> bool {
        let allowed = self.spend(peer, connection, class);
        if !allowed {
            self.dropped.over_rate(protocol);
        }
        allowed
    }

    /// Spends one token of the connection's bucket and says whether there was
    /// one, without counting a drop: a notify stream over the rate is dropped
    /// unread, and the connection that sends them pays in the same bucket as
    /// its requests (ADR 0036 rule 3 item 3). A configured peer has no limit.
    pub(super) fn spend(
        &mut self,
        peer: &PeerId,
        connection: ConnectionId,
        class: Option<ConnectionClass>,
    ) -> bool {
        (self.exempt_peers.contains(peer) && ConnectionClass::holds_node_privileges(class))
            || self.limiter.allow(connection, Instant::now())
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
    use crate::connection_gate::{SourcePrefix, punched};
    use crate::logging::{subscriber, test_support::Capture};

    /// The class of a connection where a proof of work verified.
    const NODE: Option<ConnectionClass> = Some(ConnectionClass::Node);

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
            assert!(policy.admits(&peer, id, Protocol::MailboxV1, NODE));
        }
        id
    }

    /// An incoming connection from the address in `text`, a multiaddr.
    fn incoming_from(text: &str) -> ConnectedPoint {
        ConnectedPoint::Listener {
            local_addr: "/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
            send_back_addr: text.parse().unwrap(),
        }
    }

    #[test]
    fn a_native_ipv6_source_is_cut_once_into_three_keys() {
        let mut policy = policy(&[]);
        let id = connection(1);
        policy.connection_opened(id, &incoming_from("/ip6/2001:db8:1:2::1/tcp/50000"));

        let keys = policy.source_of(id).unwrap();

        // The defaults cut the base at /56 and add the /48 and the /32.
        assert_eq!(
            keys.base,
            SourcePrefix::V6(0x2001_0db8_0001_0000_u128 << 64)
        );
        assert_eq!(
            keys.site,
            Some(SourcePrefix::V6(0x2001_0db8_0001_u128 << 80))
        );
        assert_eq!(
            keys.allocation,
            Some(SourcePrefix::V6(0x2001_0db8_u128 << 96))
        );
    }

    #[test]
    fn an_ipv4_source_and_one_that_embeds_an_ipv4_address_have_one_key() {
        let mut policy = policy(&[]);
        for (n, text) in [
            "/ip4/192.0.2.9/tcp/50000",
            "/ip6/::ffff:192.0.2.9/tcp/50000",
            "/ip6/2002:c000:209::1/tcp/50000",
        ]
        .into_iter()
        .enumerate()
        {
            let id = connection(n);
            policy.connection_opened(id, &incoming_from(text));
            let keys = policy.source_of(id).unwrap();
            assert_eq!(keys.base, SourcePrefix::V4(0xc000_0209), "{text}");
            assert_eq!((keys.site, keys.allocation), (None, None), "{text}");
        }
    }

    #[test]
    fn a_dialed_connection_and_a_name_have_no_keys() {
        let mut policy = policy(&[]);
        let dialed = connection(1);
        policy.connection_opened(
            dialed,
            &ConnectedPoint::Dialer {
                address: "/ip4/10.0.0.1/tcp/4001".parse().unwrap(),
                role_override: libp2p::core::Endpoint::Dialer,
                port_use: libp2p::core::transport::PortUse::Reuse,
            },
        );
        let named = connection(2);
        policy.connection_opened(named, &incoming_from("/dns4/example.invalid/tcp/1"));
        assert_eq!(policy.source_of(dialed), None);
        assert_eq!(policy.source_of(named), None);
        policy.connection_closed(dialed);
        assert_eq!(policy.source_of(dialed), None);
    }

    #[test]
    fn a_peer_that_makes_this_node_dial_it_again_gets_its_drained_bucket_back() {
        let mut policy = policy(&[]);
        let address: libp2p::Multiaddr = "/ip4/10.0.0.7/tcp/4001".parse().unwrap();
        let point = punched(address.clone());
        let (first, second) = (connection(1), connection(2));
        policy.connection_opened(first, &point);
        assert_eq!(
            policy.source_of(first),
            policy.prefixes.keys_of_multiaddr(&address)
        );
        let peer = PeerId::random();
        assert!(admitted_of_hundred(&mut policy, &peer, first, NODE) >= 20);
        policy.connection_closed(first);
        assert_eq!(policy.parked_buckets(), 1);

        policy.connection_opened(second, &point);

        assert_eq!(policy.parked_buckets(), 0, "the kept bucket was not taken");
        assert!(admitted_of_hundred(&mut policy, &peer, second, NODE) < 20);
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
            assert!(policy.admits(&configured, second, Protocol::MailboxV1, NODE));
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
                assert!(!policy.admits(&peer, id, Protocol::Directory, NODE));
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
            assert!(policy.admits(&configured, id, Protocol::MailboxV1, NODE));
        }
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), || {
            policy.flush_summary();
        });
        assert_eq!(capture.text(), "");
    }

    /// Spends the burst of `id` as `peer` and counts the requests that pass.
    fn admitted_of_hundred(
        policy: &mut RequestPolicy,
        peer: &PeerId,
        id: ConnectionId,
        class: Option<ConnectionClass>,
    ) -> usize {
        (0..100)
            .filter(|_| policy.admits(peer, id, Protocol::MailboxV1, class))
            .count()
    }

    #[test]
    fn a_configured_peer_is_held_to_the_rate_on_a_connection_without_the_node_class() {
        let configured = PeerId::random();
        let address = format!("/ip4/10.9.9.9/tcp/1/p2p/{configured}");
        let mut policy = policy(&["--peer", &address]);
        let exempt = connection(1);
        policy.connection_opened(exempt, &incoming(1));
        assert_eq!(
            admitted_of_hundred(&mut policy, &configured, exempt, NODE),
            100
        );
        for class in [
            None,
            Some(ConnectionClass::Undecided),
            Some(ConnectionClass::NodePending),
            Some(ConnectionClass::Client),
            Some(ConnectionClass::Closed),
        ] {
            let held = connection(2);
            policy.connection_opened(held, &incoming(2));
            let admitted = admitted_of_hundred(&mut policy, &configured, held, class);
            assert!(admitted < 100, "{class:?} kept the exemption");
            policy.connection_closed(held);
        }
    }

    #[test]
    fn the_node_class_of_one_connection_does_not_exempt_another_of_the_same_peer() {
        let configured = PeerId::random();
        let address = format!("/ip4/10.9.9.9/tcp/1/p2p/{configured}");
        let mut policy = policy(&["--peer", &address]);
        let (node, client) = (connection(1), connection(2));
        policy.connection_opened(node, &incoming(1));
        policy.connection_opened(client, &incoming(2));
        assert_eq!(
            admitted_of_hundred(&mut policy, &configured, node, NODE),
            100
        );
        let admitted = admitted_of_hundred(
            &mut policy,
            &configured,
            client,
            Some(ConnectionClass::Client),
        );
        assert!(
            admitted < 100,
            "the class leaked from one connection to another"
        );
    }
}
