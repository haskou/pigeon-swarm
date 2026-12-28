// SPDX-License-Identifier: AGPL-3.0-only
//! Which connections the forwarder takes a stream from, and opens one on. The gate of
//! the public network offers a client no path; the forwarder asks again for each stream.

use libp2p::core::{Endpoint, transport::PortUse};
use pigeon_net::{
    bulk::BulkLimits,
    forwarding::{ForwardingLimits, ForwardingSettings},
};

use super::*;

/// A connection that came to `local`.
fn listener(local: &str) -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: local.parse().expect("an address"),
        send_back_addr: "/ip4/203.0.113.7/tcp/9".parse().expect("an address"),
    }
}

/// A connection that was dialed at `address`.
fn dialer(address: &str) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address: address.parse().expect("an address"),
        role_override: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    }
}

/// A forwarder that is on, with its links from `links`, and the bulk streams of its
/// instance.
fn forwarder(network: PathNetwork, links: LinkSource) -> (Forwarder, BulkBehaviour) {
    let settings = ForwardingSettings::of(network, 4);
    let limits = ForwardingLimits::new(settings, Duration::from_secs(5), 4).expect("the defaults");
    let prefixes = PrefixLengths::new(32, 56).expect("prefix lengths");
    let is_on = true;
    let forwarding = Forwarding { is_on, limits };
    let limits = BulkLimits::for_node(16, 4).expect("limits");
    (
        Forwarder::new(forwarding, PeerId::random(), prefixes, links),
        BulkBehaviour::new(vec![protocol()], limits),
    )
}

/// On a private network the other end of a dialed connection did not ask for a link.
#[test]
fn only_a_connection_that_the_other_end_dialed_is_a_link() {
    let links = LinkSource::Dialed(HashSet::new());
    let (mut forwarder, mut bulk) = forwarder(PathNetwork::Private, links);
    let [came, dialed] = [1, 2].map(ConnectionId::new_unchecked);
    for (connection, endpoint) in [
        (came, listener("/ip4/192.0.2.1/tcp/4001")),
        (dialed, dialer("/ip4/192.0.2.1/tcp/4001")),
    ] {
        forwarder.connected(connection, PeerId::random(), &endpoint, &mut bulk);
    }
    assert_eq!(forwarder.kept, HashSet::from([came]));
}

#[test]
fn only_a_direct_connection_of_a_node_that_is_still_up_is_a_hop() {
    let relay = PeerId::random();
    let direct = ConnectionId::new_unchecked(1);
    let relayed = ConnectionId::new_unchecked(2);
    let dialed_over_a_relay = ConnectionId::new_unchecked(3);
    let links = LinkSource::Reservations(GivenReservations::default());
    let (mut forwarder, mut bulk) = forwarder(PathNetwork::Public, links);
    for (connection, endpoint) in [
        (direct, listener("/ip4/192.0.2.1/tcp/4001")),
        (
            relayed,
            listener(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{relay}/p2p-circuit")),
        ),
        (
            dialed_over_a_relay,
            dialer(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{relay}/p2p-circuit")),
        ),
    ] {
        forwarder.connected(connection, PeerId::random(), &endpoint, &mut bulk);
    }

    let node = Some(ConnectionClass::Node);
    assert!(forwarder.is_hop(direct, node));
    assert!(!forwarder.is_hop(direct, Some(ConnectionClass::Client)));
    assert!(!forwarder.is_hop(relayed, node));
    assert!(!forwarder.is_hop(dialed_over_a_relay, node));

    forwarder.closed(direct, &mut bulk);
    assert!(!forwarder.is_hop(direct, node));
}
