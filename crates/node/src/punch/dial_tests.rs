// SPDX-License-Identifier: AGPL-3.0-only
//! A dial of hole punching starts only while its relayed connection is known, because that is
//! where the addresses that the peer named are judged.

use libp2p::{
    core::{ConnectedPoint, transport::ListenerId},
    futures::task::noop_waker_ref,
    swarm::{DialError, ExpiredListenAddr, NewListenAddr, dial_opts::DialOpts},
};

use super::*;
use crate::peer_cache::test_builders::{dialer, listener, new_peer, tcp_address};

/// The relayed connection of a test.
fn circuit() -> ConnectionId {
    ConnectionId::new_unchecked(1)
}

/// More events than any test causes.
const MOST_EVENTS: usize = 100;

/// A node that `peer` asked through a relay.
fn asked_by(peer: PeerId) -> Punching {
    let rules = PunchRules {
        policy: DialPolicy::Public,
        public_addresses: vec![tcp_address([203, 0, 114, 7])],
    };
    let mut punching = Punching::new(new_peer(), rules);
    let relay = tcp_address([198, 51, 99, 7])
        .with(libp2p::multiaddr::Protocol::P2p(new_peer()))
        .with(libp2p::multiaddr::Protocol::P2pCircuit);
    let handler = punching.handle_established_inbound_connection(circuit(), peer, &relay, &relay);
    drop(handler.unwrap());
    punching
}

/// The library asks for a dial of `address`.
fn wants(punching: &mut Punching, peer: PeerId, address: Multiaddr) -> ConnectionId {
    let opts = DialOpts::peer_id(peer).addresses(vec![address]).build();
    let connection = opts.connection_id();
    punching.on_library_event(circuit(), ToSwarm::Dial { opts });
    connection
}

/// The dials that the swarm gets now.
fn dials(punching: &mut Punching) -> Vec<ConnectionId> {
    let mut dials = Vec::new();
    let mut cx = Context::from_waker(noop_waker_ref());
    for _ in 0..MOST_EVENTS {
        match punching.poll(&mut cx) {
            Poll::Ready(ToSwarm::Dial { opts }) => dials.push(opts.connection_id()),
            Poll::Ready(_) => {}
            Poll::Pending => return dials,
        }
    }
    panic!("the behaviour never comes to rest");
}

fn fails(punching: &mut Punching, peer: PeerId, connection_id: ConnectionId) {
    punching.on_swarm_event(FromSwarm::DialFailure(DialFailure {
        peer_id: Some(peer),
        error: &DialError::Aborted,
        connection_id,
    }));
}

/// A direct connection to `peer` is open at `endpoint`.
fn opens(punching: &mut Punching, number: usize, peer: PeerId, endpoint: &ConnectedPoint) {
    punching.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
        peer_id: peer,
        connection_id: ConnectionId::new_unchecked(number),
        endpoint,
        failed_addresses: &[],
        other_established: 1,
    }));
}

/// The peer proves itself on a direct connection of its own.
fn meets(punching: &mut Punching, peer: PeerId) {
    opens(punching, 2, peer, &listener(tcp_address([8, 8, 4, 4])));
    punching.proven(ConnectionId::new_unchecked(2), true, Instant::now());
}

/// Between the end of one dial and the next one the peer can prove itself on a direct
/// connection, which ends the punch. No dial of it starts then, checked or not.
#[test]
fn a_dial_that_waits_ends_with_its_punch() {
    for met in [false, true] {
        let peer = new_peer();
        let mut punching = asked_by(peer);
        let first = wants(&mut punching, peer, tcp_address([193, 0, 1, 9]));
        assert_eq!(dials(&mut punching), [first]);
        let second = wants(&mut punching, peer, tcp_address([193, 0, 1, 9]));
        assert_eq!(dials(&mut punching), [], "one at a time");

        fails(&mut punching, peer, first);
        if met {
            meets(&mut punching, peer);
        }

        let expected: &[_] = if met { &[] } else { &[second] };
        assert_eq!(dials(&mut punching), expected, "met: {met}");
    }
}

/// The swarm asks for the addresses of a dial right after it got the dial.
#[test]
fn the_addresses_of_a_dial_of_a_punch_are_judged_and_those_of_others_are_not() {
    let peer = new_peer();
    let mut punching = asked_by(peer);
    let inside = tcp_address([192, 168, 1, 1]);
    let of_the_punch = wants(&mut punching, peer, inside.clone());
    assert_eq!(dials(&mut punching), [of_the_punch]);

    let mut judge = |connection| {
        let addresses = std::slice::from_ref(&inside);
        let role = Endpoint::Listener;
        punching.handle_pending_outbound_connection(connection, Some(peer), addresses, role)
    };
    assert!(judge(of_the_punch).is_err());
    assert!(judge(ConnectionId::new_unchecked(9)).is_ok());
}

/// The node dials over IPv6 also when it listens over IPv4 only, and its own IPv6 network is
/// then one that it does not know. It is the same for the node that was asked and for the one
/// that asked, because one place judges the dials of both.
#[test]
fn a_public_ipv6_address_is_dialed_only_by_a_node_that_listens_on_one() {
    let elsewhere: Multiaddr = "/ip6/2620:fe::9/tcp/4001".parse().unwrap();
    let ipv4 = tcp_address([193, 0, 1, 9]);
    let mine: Multiaddr = "/ip6/2606:4700:12:1::5/tcp/4001".parse().unwrap();
    for listens in [false, true] {
        let peer = new_peer();
        let mut punching = asked_by(peer);
        if listens {
            let (listener_id, addr) = (ListenerId::next(), &mine);
            let new = NewListenAddr { listener_id, addr };
            punching.on_swarm_event(FromSwarm::NewListenAddr(new));
        }
        let of_the_punch = wants(&mut punching, peer, ipv4.clone());
        assert_eq!(dials(&mut punching), [of_the_punch]);

        let both = [ipv4.clone(), elsewhere.clone()];
        for (named, taken) in [(&both[..], listens), (&both[..1], true)] {
            let role = Endpoint::Listener;
            let judged =
                punching.handle_pending_outbound_connection(of_the_punch, Some(peer), named, role);
            assert_eq!(judged.is_ok(), taken, "listens: {listens}, {named:?}");
        }
    }
}

/// One relayed connection and two direct ones, of which the peer of one may say at which
/// address it sees this node.
#[test]
fn a_node_counts_what_it_holds_for_each_open_connection() {
    let mut punching = asked_by(new_peer());
    assert_eq!(punching.held(), 1);
    let address = tcp_address([8, 8, 4, 4]);
    opens(&mut punching, 2, new_peer(), &listener(address.clone()));
    assert_eq!(punching.held(), 2);
    opens(&mut punching, 3, new_peer(), &dialer(address));
    assert_eq!(punching.held(), 4);
}

#[test]
fn the_swarm_tells_at_which_addresses_the_node_listens() {
    let mut punching = Punching::new(new_peer(), PunchRules::default());
    let address = tcp_address([8, 8, 4, 4]);
    let (listener_id, addr) = (ListenerId::next(), &address);
    let listens = NewListenAddr { listener_id, addr };
    punching.on_swarm_event(FromSwarm::NewListenAddr(listens));
    assert_eq!(punching.names(), std::slice::from_ref(addr));
    let expired = ExpiredListenAddr { listener_id, addr };
    punching.on_swarm_event(FromSwarm::ExpiredListenAddr(expired));
    assert_eq!(punching.names(), []);
}
