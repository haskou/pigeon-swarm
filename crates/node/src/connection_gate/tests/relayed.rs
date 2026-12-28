// SPDX-License-Identifier: AGPL-3.0-only
//! What the gate does with a connection through a relay (networks design section 4.3.5):
//! the peers behind one relay share the address of the relay, so they take nothing from the
//! direct connections of that address, and the other way round.

use libp2p::{
    multiaddr::Protocol,
    swarm::{
        ListenError,
        behaviour::{ExternalAddrConfirmed, ExternalAddrExpired, ListenFailure},
    },
};

use super::*;

/// The limits of a node that has one place of each kind for direct connections.
const ONE_OF_EACH: GateLimits = GateLimits {
    max_pending_incoming: 1,
    max_established_incoming: 1,
    max_incoming_per_prefix: 1,
    max_pending_per_prefix: 1,
    ..WIDE
};

/// The address of the relay, which is also the one that a direct connection comes from.
fn relay_host() -> Multiaddr {
    one_ipv4(0)
}

fn circuit_at(relay: PeerId) -> Multiaddr {
    relay_host()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
}

/// The address that the swarm confirms when `relay` granted a reservation.
fn reservation_at(relay: PeerId) -> Multiaddr {
    circuit_at(relay).with(Protocol::P2p(PeerId::random()))
}

fn reserved(limits: GateLimits, relays: &[PeerId]) -> ConnectionGate {
    let mut gate = gate(limits, []);
    for relay in relays {
        let addr = reservation_at(*relay);
        gate.on_swarm_event(FromSwarm::ExternalAddrConfirmed(ExternalAddrConfirmed {
            addr: &addr,
        }));
    }
    gate
}

fn begins(gate: &mut ConnectionGate, n: usize, relay: PeerId) -> Result<(), Refusal> {
    let source = Multiaddr::empty().with(Protocol::P2p(PeerId::random()));
    verdict(gate.handle_pending_inbound_connection(id(n), &circuit_at(relay), &source))
}

fn finishes(
    gate: &mut ConnectionGate,
    n: usize,
    relay: PeerId,
    peer: PeerId,
) -> Result<(), Refusal> {
    let source = Multiaddr::empty().with(Protocol::P2p(peer));
    verdict(gate.handle_established_inbound_connection(id(n), peer, &circuit_at(relay), &source))
}

fn comes_through(
    gate: &mut ConnectionGate,
    n: usize,
    relay: PeerId,
    peer: PeerId,
) -> Result<(), Refusal> {
    begins(gate, n, relay)?;
    finishes(gate, n, relay, peer)
}

/// This node dials `peer` behind `relay` and the handshake ends well.
fn dials_through(
    gate: &mut ConnectionGate,
    n: usize,
    relay: PeerId,
    peer: PeerId,
) -> Result<(), Refusal> {
    let to = circuit_at(relay).with(Protocol::P2p(peer));
    verdict(gate.handle_pending_outbound_connection(
        id(n),
        Some(peer),
        std::slice::from_ref(&to),
        Endpoint::Dialer,
    ))?;
    dialed(gate, n, peer, &to, Endpoint::Dialer)
}

#[test]
fn the_gate_learns_of_a_reservation_and_of_its_end_from_the_address_that_the_swarm_confirms() {
    let relay = PeerId::random();
    let peer = PeerId::random();
    let mut gate = gate(WIDE, []);
    assert_eq!(begins(&mut gate, 1, relay), Err(Refusal::UnknownRelay));

    // A direct address of this node says nothing about a relay.
    let direct = relay_host().with(Protocol::P2p(relay));
    gate.on_swarm_event(FromSwarm::ExternalAddrConfirmed(ExternalAddrConfirmed {
        addr: &direct,
    }));
    assert_eq!(begins(&mut gate, 2, relay), Err(Refusal::UnknownRelay));

    let address = reservation_at(relay);
    gate.on_swarm_event(FromSwarm::ExternalAddrConfirmed(ExternalAddrConfirmed {
        addr: &address,
    }));
    assert_eq!(comes_through(&mut gate, 3, relay, peer), Ok(()));

    gate.on_swarm_event(FromSwarm::ExternalAddrExpired(ExternalAddrExpired {
        addr: &address,
    }));
    assert_eq!(begins(&mut gate, 4, relay), Err(Refusal::UnknownRelay));
}

#[test]
fn peers_behind_a_relay_and_direct_connections_of_its_address_take_nothing_from_each_other() {
    let relays = [PeerId::random(), PeerId::random(), PeerId::random()];
    let mut gate = reserved(ONE_OF_EACH, &relays);
    for (n, relay) in [0, 0, 1, 1, 2, 2].into_iter().enumerate() {
        begins(&mut gate, n, relays[relay]).unwrap();
        if n % 2 == 0 {
            finishes(&mut gate, n, relays[relay], PeerId::random()).unwrap();
        }
    }
    assert_eq!(gate.relayed().held(), 6);
    let direct = (
        gate.ledger().pending_incoming(),
        gate.ledger().established_incoming(),
    );
    assert_eq!(direct, (0, 0), "nothing among the direct ones");
    assert_eq!(
        begins(&mut gate, 6, relays[0]),
        Err(Refusal::PerRelay),
        "the caps of relayed connections hold in the gate"
    );

    assert_eq!(
        connects_in(&mut gate, 100, PeerId::random(), &relay_host()),
        Ok(()),
        "the address of the relay still has its place"
    );

    gate.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
        local_addr: &relay_host(),
        send_back_addr: &relay_host(),
        error: &ListenError::Aborted,
        connection_id: id(0),
        peer_id: None,
    }));
    assert_eq!(
        comes_through(&mut gate, 7, relays[0], PeerId::random()),
        Ok(()),
        "a full address takes no place of the peers behind it"
    );
}

#[test]
fn a_relayed_connection_counts_among_the_connections_of_its_peer() {
    let limits = GateLimits {
        max_established_per_peer: 1,
        ..WIDE
    };
    let relay = PeerId::random();
    for relayed_comes_in in [true, false] {
        let through = if relayed_comes_in {
            comes_through
        } else {
            dials_through
        };
        let peer = PeerId::random();
        let mut direct_first = reserved(limits, &[relay]);
        connects_in(&mut direct_first, 1, peer, &many_ipv4(1)).unwrap();
        assert_eq!(
            through(&mut direct_first, 2, relay, peer),
            Err(Refusal::PerPeer),
            "comes in: {relayed_comes_in}"
        );
        assert_eq!(direct_first.relayed().held(), 0, "a refusal keeps nothing");

        let mut relayed_first = reserved(limits, &[relay]);
        through(&mut relayed_first, 1, relay, peer).unwrap();
        assert_eq!(
            connects_in(&mut relayed_first, 2, peer, &many_ipv4(1)),
            Err(Refusal::PerPeer),
            "comes in: {relayed_comes_in}"
        );
    }
}

#[test]
fn the_dials_of_this_node_through_relays_have_the_caps_of_the_way_out() {
    let relay = PeerId::random();
    let mut gate = gate(WIDE, []);
    for n in 0..2 {
        assert_eq!(dials_through(&mut gate, n, relay, PeerId::random()), Ok(()));
    }

    assert_eq!(
        dials_through(&mut gate, 2, relay, PeerId::random()),
        Err(Refusal::PerRelay)
    );
}

#[test]
fn a_relayed_connection_gives_its_place_back_however_it_ends() {
    let relay = PeerId::random();
    let peer = PeerId::random();
    let (local, source) = (circuit_at(relay), Multiaddr::empty());
    let point = ConnectedPoint::Listener {
        local_addr: local.clone(),
        send_back_addr: source.clone(),
    };
    let ends = [
        (
            "closed",
            FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id: peer,
                connection_id: id(1),
                endpoint: &point,
                cause: None,
                remaining_established: 0,
            }),
        ),
        (
            "failed before it was up",
            FromSwarm::ListenFailure(ListenFailure {
                local_addr: &local,
                send_back_addr: &source,
                error: &ListenError::Aborted,
                connection_id: id(1),
                peer_id: None,
            }),
        ),
        (
            "failed dial",
            FromSwarm::DialFailure(DialFailure {
                peer_id: Some(peer),
                error: &DialError::Aborted,
                connection_id: id(1),
            }),
        ),
    ];
    for (name, end) in ends {
        let mut gate = reserved(WIDE, &[relay]);
        if name == "failed dial" {
            dials_through(&mut gate, 1, relay, peer).unwrap();
        } else {
            comes_through(&mut gate, 1, relay, peer).unwrap();
        }
        assert_eq!(gate.relayed().held(), 1, "{name}");

        gate.on_swarm_event(end);

        assert_eq!(gate.relayed().held(), 0, "{name}");
        assert!(gate.ledger().is_empty(), "{name}");
    }
}
