// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses that a node names to a peer: which reports count, how they are weighed, and
//! the order and the limits of the list.

use pigeon_net::dial_filter::DialPolicy;

use super::*;
use crate::{
    connection_gate::punched,
    peer_cache::test_builders::{dialer, listener, new_peer, tcp_address},
};

const MINE: &str = "/ip4/203.0.114.7/tcp/61000";
const OTHER: &str = "/ip4/198.51.99.7/tcp/61000";

fn parsed(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// The own addresses of a node and the connections of a test.
struct Known {
    own: OwnAddresses,
    connections: usize,
}

impl Known {
    fn named(public_addresses: &[&str]) -> Self {
        Self::under(DialPolicy::Public, public_addresses)
    }

    fn under(policy: DialPolicy, public_addresses: &[&str]) -> Self {
        let public_addresses = public_addresses.iter().map(|text| parsed(text)).collect();
        let rules = PunchRules {
            policy,
            public_addresses,
        };
        Self {
            own: OwnAddresses::new(new_peer(), rules),
            connections: 0,
        }
    }

    fn open(&mut self, point: &ConnectedPoint) -> ConnectionId {
        self.connections += 1;
        let connection = ConnectionId::new_unchecked(self.connections);
        self.own.opened(connection, point);
        connection
    }

    /// A node that this one dialed at `reporter` and that proved itself sees it at `address`.
    fn report(&mut self, reporter: [u8; 4], address: &str) -> ConnectionId {
        self.report_over(&dialer(tcp_address(reporter)), address)
    }

    fn report_over(&mut self, point: &ConnectedPoint, address: &str) -> ConnectionId {
        let connection = self.open(point);
        self.own.proven(connection);
        self.own.reported(connection, &parsed(address));
        connection
    }

    fn list(&self) -> Vec<String> {
        let own = libp2p::multiaddr::Protocol::P2p(self.own.local);
        self.own
            .to_name()
            .into_iter()
            .map(|mut address| {
                // With the id of this node behind it or without: both are one address.
                if address.iter().last() == Some(own.clone()) {
                    address.pop();
                }
                address.to_string()
            })
            .collect()
    }
}

fn nothing() -> Vec<String> {
    Vec::new()
}

#[test]
fn a_report_of_a_node_that_this_one_dialed_and_that_proved_itself_counts() {
    let mut known = Known::named(&[]);
    assert_eq!(known.list(), nothing(), "it knows none before");

    // The port is the one that the router chose, not the one the node listens on.
    known.own.listens(&parsed("/ip4/192.168.1.5/tcp/4001"));
    known.report([8, 8, 0, 1], MINE);
    assert_eq!(known.list(), [MINE]);
}

#[test]
fn a_report_over_any_other_connection_does_not_count() {
    let relay = new_peer();
    let circuit = parsed(&format!("/ip4/8.8.0.1/tcp/4001/p2p/{relay}/p2p-circuit"));
    let points = [
        ("incoming", listener(tcp_address([8, 8, 0, 1]))),
        ("punched for the peer", punched(tcp_address([8, 8, 0, 1]))),
        ("through a relay", dialer(circuit)),
        ("QUIC", dialer(parsed("/ip4/8.8.0.1/udp/4001/quic-v1"))),
    ];
    for (which, point) in points {
        let mut known = Known::named(&[]);
        known.report_over(&point, MINE);
        assert_eq!(known.list(), nothing(), "{which}");
    }

    let mut known = Known::named(&[]);
    let unproven = known.open(&dialer(tcp_address([8, 8, 0, 1])));
    known.own.reported(unproven, &parsed(MINE));
    assert_eq!(known.list(), nothing(), "no proof of work verified on it");
    known
        .own
        .reported(ConnectionId::new_unchecked(99), &parsed(MINE));
    assert_eq!(known.list(), nothing(), "a connection that nobody opened");
}

#[test]
fn a_report_ends_with_its_connection() {
    let mut known = Known::named(&[]);
    let first = known.report([8, 8, 0, 1], MINE);
    let second = known.report([9, 9, 0, 1], OTHER);

    known.own.closed(second);
    assert_eq!(known.list(), [MINE]);
    known.own.closed(first);
    assert_eq!(known.list(), nothing());
    assert_eq!(
        known.own.held(),
        0,
        "nothing of a closed connection is left"
    );
}

#[test]
fn a_node_that_reports_again_replaces_what_it_said() {
    let mut known = Known::named(&[]);
    let connection = known.report([8, 8, 0, 1], OTHER);
    known.own.reported(connection, &parsed(MINE));
    assert_eq!(known.list(), [MINE]);
}

/// One operator with many machines in one network has one voice.
#[test]
fn the_nodes_of_one_network_have_one_vote_together() {
    let mut known = Known::named(&[]);
    known.report([8, 8, 0, 1], MINE);
    known.report([9, 9, 0, 1], MINE);
    for host in 1..=3 {
        known.report([7, 7, host, 1], OTHER);
    }
    assert_eq!(known.list(), [MINE], "two networks against one");

    let mut known = Known::named(&[]);
    for host in 1..=2 {
        let of_one_32 = format!("/ip6/2606:4700:{host}::1/tcp/4001");
        known.report_over(&dialer(parsed(&of_one_32)), OTHER);
    }
    for net in 1..=2 {
        let of_two_32 = format!("/ip6/2620:{net}::1/tcp/4001");
        known.report_over(&dialer(parsed(&of_two_32)), MINE);
    }
    // The newest wins a tie, so the last report is the other address again.
    known.report_over(&dialer(parsed("/ip6/2606:4700:9::1/tcp/4001")), OTHER);
    assert_eq!(known.list(), [MINE], "two IPv6 networks against one");
}

#[test]
fn the_address_that_most_report_is_named_and_the_newest_when_they_tie() {
    let mut known = Known::named(&[]);
    known.report([8, 8, 0, 1], MINE);
    known.report([9, 9, 0, 1], OTHER);
    assert_eq!(known.list(), [OTHER], "one each: the newest");
    known.report([7, 7, 0, 1], MINE);
    known.report([6, 6, 0, 1], MINE);
    known.report([5, 5, 0, 1], OTHER);
    assert_eq!(known.list(), [MINE], "three against two");
}

/// What a peer reports is judged like what a peer names.
#[test]
fn an_address_that_a_peer_would_refuse_is_never_named() {
    for bad in [
        "/ip4/192.168.1.5/tcp/4001",
        "/ip4/10.0.0.5/tcp/4001",
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/203.0.114.7/tcp/443",
        "/ip4/203.0.114.7/udp/4001/quic-v1",
        "/dns4/node.example/tcp/4001",
    ] {
        let mut known = Known::named(&[bad]);
        known.own.listens(&parsed(bad));
        known.report([8, 8, 0, 1], bad);
        assert_eq!(known.list(), nothing(), "{bad}");
    }
}

/// A reported address that would be refused must not hide a good one behind its votes.
#[test]
fn votes_for_an_address_that_is_never_named_do_not_hide_the_good_one() {
    let mut known = Known::named(&[]);
    known.report([8, 8, 0, 1], MINE);
    for net in 5..=7 {
        known.report([net, net, 0, 1], "/ip4/192.168.1.5/tcp/4001");
    }
    assert_eq!(known.list(), [MINE]);
}

#[test]
fn the_list_names_the_addresses_of_the_operator_then_the_listened_ones_then_the_reported_one() {
    let mut known = Known::named(&["/ip4/203.0.114.1/tcp/4001"]);
    known.own.listens(&parsed("/ip4/203.0.114.2/tcp/4001"));
    known.report([8, 8, 0, 1], "/ip6/2606:4700::3/tcp/4001");
    assert_eq!(
        known.list(),
        [
            "/ip4/203.0.114.1/tcp/4001",
            "/ip4/203.0.114.2/tcp/4001",
            "/ip6/2606:4700::3/tcp/4001",
        ]
    );
    known
        .own
        .stops_listening(&parsed("/ip4/203.0.114.2/tcp/4001"));
    known.report([9, 9, 0, 1], "/ip6/2606:4700::3/tcp/4001");
    assert_eq!(
        known.list(),
        ["/ip4/203.0.114.1/tcp/4001", "/ip6/2606:4700::3/tcp/4001"]
    );
}

/// A router at home blocks what comes in over IPv6, so listening there proves nothing.
#[test]
fn a_public_ipv6_address_is_not_named_because_the_node_listens_on_it() {
    let mut known = Known::named(&[]);
    known.own.listens(&parsed("/ip6/2606:4700::3/tcp/4001"));
    assert_eq!(known.list(), nothing());
}

#[test]
fn the_list_holds_two_of_an_ip_version_and_no_address_twice() {
    let named = [
        "/ip4/203.0.114.1/tcp/4001",
        "/ip4/203.0.114.2/tcp/4001",
        "/ip4/203.0.114.3/tcp/4001",
        "/ip6/2606:4700::1/tcp/4001",
        "/ip6/2606:4700::2/tcp/4001",
        "/ip6/2606:4700::3/tcp/4001",
    ];
    let mut known = Known::named(&named);
    known.report([8, 8, 0, 1], MINE);
    assert_eq!(known.list(), [named[0], named[1], named[3], named[4]]);

    let mut known = Known::named(&[MINE]);
    known.own.listens(&parsed(MINE));
    known.report([8, 8, 0, 1], MINE);
    known.report([9, 9, 0, 1], MINE);
    assert_eq!(known.list(), [MINE], "one address, three sources");
}

#[test]
fn an_internal_address_is_named_only_where_the_node_dials_internal_ones() {
    let internal = "/ip4/10.0.0.5/tcp/4001";
    let mut known = Known::under(DialPolicy::PublicPlusInternal, &[]);
    known.report([8, 8, 0, 1], internal);
    assert_eq!(known.list(), [internal]);
}

/// The networks that a peer may not name: where the node listens, was seen or is named.
#[test]
fn every_address_of_the_node_is_known_named_to_peers_or_not() {
    let (lan, named) = ("/ip4/192.168.1.5/tcp/4001", "/ip4/203.0.114.1/tcp/4001");
    let mut known = Known::named(&[named]);
    known.own.listens(&parsed(lan));
    let connection = known.report([8, 8, 0, 1], MINE);
    let seen = |known: &Known| {
        let mut all: Vec<String> = known.own.known().iter().map(ToString::to_string).collect();
        all.sort();
        all.dedup();
        all
    };
    assert_eq!(seen(&known), [lan, named, MINE]);

    known.own.stops_listening(&parsed(lan));
    known.own.closed(connection);
    assert_eq!(seen(&known), [named]);
}
