// SPDX-License-Identifier: AGPL-3.0-only
//! Which listen addresses are addresses of this node, which it names to a peer, which of many
//! reports it takes, and when it takes a public IPv6 address of a peer.

use pigeon_net::dial_filter::DialPolicy;

use super::*;
use crate::{
    peer_cache::test_builders::{dialer, new_peer, tcp_address},
    punch::addresses::check_named,
};

fn own(policy: DialPolicy) -> OwnAddresses {
    own_named(policy, &[])
}

fn own_named(policy: DialPolicy, public_addresses: &[&str]) -> OwnAddresses {
    let rules = PunchRules {
        policy,
        public_addresses: parsed(public_addresses),
    };
    OwnAddresses::new(new_peer(), rules)
}

fn parsed(addresses: &[&str]) -> Vec<Multiaddr> {
    addresses.iter().map(|text| text.parse().unwrap()).collect()
}

/// The address of a reservation begins with that of the relay: a peer may stand beside the
/// relay, and nobody reaches this node there.
#[test]
fn the_address_of_a_reservation_is_none_of_this_node() {
    let mut own = own(DialPolicy::Public);
    let at_a_relay = tcp_address([198, 51, 99, 7])
        .with(Protocol::P2p(new_peer()))
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(own.local));
    own.listens(&at_a_relay);
    assert_eq!(own.known(), []);
    assert_eq!(own.to_name(), []);
}

/// It says nothing to a peer in another home, where the same address is another host.
#[test]
fn an_internal_listen_address_is_known_and_never_named() {
    for policy in [DialPolicy::Public, DialPolicy::PublicPlusInternal] {
        let mut own = own(policy);
        let (inside, outside) = (tcp_address([192, 168, 1, 7]), tcp_address([8, 8, 4, 4]));
        own.listens(&inside);
        own.listens(&outside);
        assert_eq!(own.known().len(), 2, "{policy:?}");
        assert_eq!(own.to_name(), [outside], "{policy:?}");
    }
}

#[test]
fn a_node_knows_an_address_for_as_long_as_it_listens_there() {
    let mut own = own(DialPolicy::Public);
    let address = tcp_address([8, 8, 4, 4]);
    own.listens(&address);
    assert_eq!(own.known(), std::slice::from_ref(&address));
    own.stops_listening(&address);
    assert_eq!(own.known(), []);
    assert_eq!(own.to_name(), []);
}

/// Eight nodes in eight networks name an address each, so no address has more votes. The
/// order in which they stand in the table differs from node to node.
#[test]
fn of_many_addresses_with_one_vote_each_the_newest_is_named() {
    for _ in 0..16 {
        let mut own = own(DialPolicy::Public);
        for number in 1..=8 {
            let connection = ConnectionId::new_unchecked(usize::from(number));
            own.opened(connection, &dialer(tcp_address([8, number, 0, 1])));
            own.proven(connection);
            own.reported(connection, &tcp_address([9, 9, 9, number]));
        }
        assert_eq!(own.to_name(), [tcp_address([9, 9, 9, 8])]);
    }
}

const MINE: &str = "/ip6/2606:4700:12:1::5/tcp/4001";
const NEIGHBOUR: &str = "/ip6/2606:4700:12:ffff::9/tcp/9100";
const ELSEWHERE: &str = "/ip6/2620:fe::9/tcp/4001";
const IPV4: &str = "/ip4/193.0.4.9/tcp/4001";

/// What the node says to a list of a peer, by both rules about its own networks.
fn judge(own: &OwnAddresses, named: &[&str]) -> Result<(), AddressRefusal> {
    let (named, policy) = (parsed(named), own.rules.policy);
    check_named(&named, new_peer(), policy, &own.known()).and(own.check_ipv6(&named))
}

/// The proven peer of a connection that this node dialed sees it at `address`.
fn reports(own: &mut OwnAddresses, address: &str) {
    let connection = ConnectionId::new_unchecked(1);
    own.opened(connection, &dialer(tcp_address([8, 8, 0, 1])));
    own.proven(connection);
    own.reported(connection, &address.parse().unwrap());
}

/// The kernel dials over IPv6 without a listener there, so the node would reach a host of its
/// own home and not know it. The peer that reports an address can be the one that asks.
#[test]
fn a_node_that_knows_no_ipv6_address_of_its_own_takes_none_whatever_others_report() {
    let mut own = own(DialPolicy::Public);
    own.listens(&tcp_address([192, 168, 1, 5]));
    for reported in [None, Some(MINE), Some(ELSEWHERE)] {
        if let Some(address) = reported {
            reports(&mut own, address);
        }
        for named in [&[NEIGHBOUR][..], &[IPV4, NEIGHBOUR]] {
            assert!(judge(&own, named).is_err(), "{named:?}, {reported:?}");
        }
        assert_eq!(judge(&own, &[IPV4]), Ok(()), "{reported:?}");
    }
}

#[test]
fn a_node_takes_an_ipv6_address_of_another_network_while_it_listens_on_a_public_one() {
    let mut own = own(DialPolicy::Public);
    let mine: Multiaddr = MINE.parse().unwrap();
    own.listens(&mine);
    assert_eq!(judge(&own, &[IPV4, ELSEWHERE]), Ok(()));
    assert_eq!(judge(&own, &[NEIGHBOUR]), Err(AddressRefusal::OwnNetwork));

    own.stops_listening(&mine);
    let refused = Err(AddressRefusal::UnknownNetwork);
    assert_eq!(judge(&own, &[IPV4, ELSEWHERE]), refused);
}

#[test]
fn a_node_takes_an_ipv6_address_of_another_network_when_its_operator_named_a_public_one() {
    let own = own_named(DialPolicy::Public, &[MINE]);
    assert_eq!(judge(&own, &[IPV4, ELSEWHERE]), Ok(()));
    assert_eq!(judge(&own, &[NEIGHBOUR]), Err(AddressRefusal::OwnNetwork));

    let own = own_named(DialPolicy::Public, &[IPV4]);
    let refused = Err(AddressRefusal::UnknownNetwork);
    assert_eq!(judge(&own, &[ELSEWHERE]), refused, "an IPv4 one");
}

#[test]
fn an_internal_ipv6_listener_says_nothing_about_the_public_network_of_the_node() {
    let inside = "/ip6/fd00::5/tcp/4001";
    for policy in [DialPolicy::Public, DialPolicy::PublicPlusInternal] {
        for listened in [inside, "/ip6/::1/tcp/4001", "/ip6/fe80::1/tcp/4001"] {
            let mut own = own(policy);
            own.listens(&listened.parse().unwrap());
            let refused = Err(AddressRefusal::UnknownNetwork);
            assert_eq!(judge(&own, &[ELSEWHERE]), refused, "{listened} {policy:?}");
        }
    }
    let own = own(DialPolicy::PublicPlusInternal);
    assert_eq!(
        judge(&own, &[inside]),
        Ok(()),
        "the rule is for public ones"
    );
}
