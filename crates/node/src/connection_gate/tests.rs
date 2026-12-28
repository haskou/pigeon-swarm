// SPDX-License-Identifier: AGPL-3.0-only
//! What the gate does with a connection that a peer made this node open (ADR
//! 0034 section 2.4): it counts as an incoming one, before the dial and after
//! it, and a dial of this node's own does not. The gate is called as the swarm
//! calls it; the refusal before the dial goes through a real swarm.

use libp2p::{
    Swarm, Transport,
    core::{ConnectedPoint, muxing::StreamMuxerBox, transport::dummy::DummyTransport},
    swarm::{
        self, DialError,
        behaviour::{ConnectionClosed, DialFailure},
        dial_opts::DialOpts,
    },
};

use super::{
    opened_by::test_support::punched,
    test_support::{WIDE, gate_config},
    *,
};

mod relayed;

fn gate(limits: GateLimits, configured_peers: impl IntoIterator<Item = PeerId>) -> ConnectionGate {
    ConnectionGate::from_config(gate_config(limits, configured_peers))
}

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// The same IPv4 address for every `n`.
fn one_ipv4(_n: u8) -> Multiaddr {
    address("/ip4/198.51.100.7/tcp/4001")
}

/// An IPv4 address of its own for each `n`.
fn many_ipv4(n: u8) -> Multiaddr {
    address(&format!("/ip4/198.51.100.{n}/tcp/4001"))
}

/// A `/56` of its own for each `n`, all in one `/48`.
fn one_site(n: u8) -> Multiaddr {
    address(&format!("/ip6/2001:db8:1:{n}00::1/tcp/4001"))
}

/// A `/48` of its own for each `n`, all in one `/32`.
fn one_allocation(n: u8) -> Multiaddr {
    address(&format!("/ip6/2001:db8:{n}::1/tcp/4001"))
}

/// The verdict of the gate, with the refusal it names.
fn verdict<T>(answer: Result<T, ConnectionDenied>) -> Result<(), Refusal> {
    answer
        .map(|_| ())
        .map_err(|denied| denied.downcast::<Refusal>().unwrap())
}

/// `peer` connects in from `from` and finishes its handshake.
fn connects_in(
    gate: &mut ConnectionGate,
    n: usize,
    peer: PeerId,
    from: &Multiaddr,
) -> Result<(), Refusal> {
    let here = address("/ip4/203.0.113.1/tcp/4001");
    verdict(gate.handle_pending_inbound_connection(id(n), &here, from))?;
    verdict(gate.handle_established_inbound_connection(id(n), peer, &here, from))
}

/// A dial to `to` in `role` finished its handshake with `peer`.
fn dialed(
    gate: &mut ConnectionGate,
    n: usize,
    peer: PeerId,
    to: &Multiaddr,
    role: Endpoint,
) -> Result<(), Refusal> {
    verdict(gate.handle_established_outbound_connection(id(n), peer, to, role, PortUse::Reuse))
}

/// One limit of an incoming connection, set so that two connections fill it.
struct Share {
    name: &'static str,
    limits: GateLimits,
    configured: HashSet<PeerId>,
    source: fn(u8) -> Multiaddr,
    one_peer: bool,
    refusal: Refusal,
}

fn shares_that_hold_two() -> Vec<Share> {
    let share = |name, limits, source, refusal| Share {
        name,
        limits,
        configured: HashSet::new(),
        source,
        one_peer: false,
        refusal,
    };
    vec![
        share(
            "total",
            GateLimits {
                max_established_incoming: 2,
                ..WIDE
            },
            many_ipv4,
            Refusal::EstablishedIncoming,
        ),
        Share {
            configured: HashSet::from([PeerId::random()]),
            ..share(
                "reserve",
                GateLimits {
                    max_established_incoming: 3,
                    peer_reserved_slots: 1,
                    ..WIDE
                },
                many_ipv4,
                Refusal::EstablishedIncoming,
            )
        },
        share(
            "base prefix",
            GateLimits {
                max_incoming_per_prefix: 2,
                ..WIDE
            },
            one_ipv4,
            Refusal::PerPrefix,
        ),
        share(
            "/48",
            GateLimits {
                max_incoming_per_ipv6_48: 2,
                ..WIDE
            },
            one_site,
            Refusal::PerSite,
        ),
        share(
            "/32",
            GateLimits {
                max_incoming_per_ipv6_32: 2,
                ..WIDE
            },
            one_allocation,
            Refusal::PerAllocation,
        ),
        Share {
            one_peer: true,
            ..share(
                "peer",
                GateLimits {
                    max_established_per_peer: 2,
                    ..WIDE
                },
                many_ipv4,
                Refusal::PerPeer,
            )
        },
    ]
}

#[test]
fn a_dial_that_a_peer_asked_for_is_taken_below_each_limit_of_an_incoming_one_and_refused_at_it() {
    for share in shares_that_hold_two() {
        for first_connects_in in [true, false] {
            let name = share.name;
            let mut gate = gate(share.limits, share.configured.clone());
            let one = PeerId::random();
            let peer = || {
                if share.one_peer {
                    one
                } else {
                    PeerId::random()
                }
            };
            let first = if first_connects_in {
                connects_in(&mut gate, 1, peer(), &(share.source)(1))
            } else {
                dialed(&mut gate, 1, peer(), &(share.source)(1), Endpoint::Listener)
            };
            assert_eq!(first, Ok(()), "{name}");
            assert_eq!(
                dialed(&mut gate, 2, peer(), &(share.source)(2), Endpoint::Listener),
                Ok(()),
                "{name}: one place is left"
            );
            assert_eq!(
                dialed(&mut gate, 3, peer(), &(share.source)(3), Endpoint::Listener),
                Err(share.refusal),
                "{name}: no place is left"
            );
            assert_eq!(gate.ledger().established_incoming(), 2, "{name}");
        }
    }
}

#[test]
fn a_dial_of_this_nodes_own_takes_no_place_of_an_incoming_connection() {
    let mut gate = gate(
        GateLimits {
            max_established_incoming: 1,
            max_incoming_per_prefix: 1,
            ..WIDE
        },
        [],
    );
    for n in 0..3 {
        assert_eq!(
            dialed(
                &mut gate,
                n,
                PeerId::random(),
                &one_ipv4(0),
                Endpoint::Dialer
            ),
            Ok(())
        );
    }
    assert_eq!(gate.ledger().established_incoming(), 0);
    assert_eq!(
        connects_in(&mut gate, 9, PeerId::random(), &one_ipv4(0)),
        Ok(())
    );
}

/// A gate of three places, one of them kept for `configured`, that holds
/// `strangers` incoming connections.
fn gate_with_a_reserve(configured: PeerId, strangers: u8) -> ConnectionGate {
    let mut gate = gate(
        GateLimits {
            max_established_incoming: 3,
            peer_reserved_slots: 1,
            ..WIDE
        },
        [configured],
    );
    for n in 0..strangers {
        let connection = 1_000 + usize::from(n);
        connects_in(&mut gate, connection, PeerId::random(), &many_ipv4(n)).unwrap();
    }
    gate
}

/// Asks a swarm behind `gate` to dial `peer`, in the listener role or not. The
/// swarm answers `Ok` when it handed the dial to its transport.
fn starts_dial(gate: ConnectionGate, peer: PeerId, listener_role: bool) -> Result<(), Refusal> {
    let transport = DummyTransport::<(PeerId, StreamMuxerBox)>::new().boxed();
    let mut swarm = Swarm::new(
        transport,
        gate,
        PeerId::random(),
        swarm::Config::without_executor(),
    );
    let dial = DialOpts::peer_id(peer).addresses(vec![many_ipv4(200)]);
    let dial = if listener_role {
        dial.override_role().build()
    } else {
        dial.build()
    };
    match swarm.dial(dial) {
        Ok(()) => Ok(()),
        Err(DialError::Denied { cause }) => verdict::<()>(Err(cause)),
        Err(other) => panic!("the dial failed for another reason: {other}"),
    }
}

#[test]
fn a_dial_that_a_peer_asked_for_does_not_start_when_no_place_is_left_for_that_peer() {
    let (configured, stranger) = (PeerId::random(), PeerId::random());
    let full = Err(Refusal::EstablishedIncoming);
    for (strangers, peer, expected) in [
        (1, stranger, Ok(())),
        (2, stranger, full),
        (2, configured, Ok(())),
    ] {
        let gate = gate_with_a_reserve(configured, strangers);
        assert_eq!(
            starts_dial(gate, peer, true),
            expected,
            "{strangers} strangers, configured: {}",
            peer == configured
        );
    }

    let mut gate = gate_with_a_reserve(configured, 2);
    connects_in(&mut gate, 2_000, configured, &many_ipv4(100)).unwrap();
    assert_eq!(starts_dial(gate, configured, true), full, "the total binds");

    let gate = gate_with_a_reserve(configured, 2);
    assert_eq!(starts_dial(gate, stranger, false), Ok(()), "an own dial");
}

#[test]
fn a_dial_that_names_no_peer_counts_as_a_strangers_and_an_admitted_dial_gets_no_new_address() {
    let configured = PeerId::random();
    for (strangers, expected) in [(1, Ok(())), (2, Err(Refusal::EstablishedIncoming))] {
        let mut gate = gate_with_a_reserve(configured, strangers);
        let answer = gate.handle_pending_outbound_connection(
            id(1),
            None,
            &[many_ipv4(200)],
            Endpoint::Listener,
        );
        if let Ok(added) = &answer {
            assert!(added.is_empty(), "{added:?}");
        }
        assert_eq!(verdict(answer), expected, "{strangers} strangers");
    }
}

#[test]
fn a_dial_that_a_peer_asked_for_gives_every_place_back_however_it_ends() {
    let peer = PeerId::random();
    let to = one_site(1);
    let point = punched(to.clone());
    let closed = FromSwarm::ConnectionClosed(ConnectionClosed {
        peer_id: peer,
        connection_id: id(1),
        endpoint: &point,
        cause: None,
        remaining_established: 0,
    });
    // The swarm reports a refusal by a later behaviour as a failed dial.
    let failed = FromSwarm::DialFailure(DialFailure {
        peer_id: Some(peer),
        error: &DialError::Aborted,
        connection_id: id(1),
    });
    for (name, end) in [("closed", closed), ("refused by another behaviour", failed)] {
        let mut gate = gate(WIDE, []);
        dialed(&mut gate, 1, peer, &to, Endpoint::Listener).unwrap();
        assert_eq!(gate.ledger().established_incoming(), 1, "{name}");

        gate.on_swarm_event(end);

        assert!(gate.ledger().is_empty(), "{name}");
    }

    // A dial that fails before its handshake ends, and one that the gate refuses.
    let mut gate = gate(
        GateLimits {
            max_established_per_peer: 0,
            ..WIDE
        },
        [],
    );
    let pending = gate.handle_pending_outbound_connection(
        id(1),
        Some(peer),
        std::slice::from_ref(&to),
        Endpoint::Listener,
    );
    assert_eq!(verdict(pending), Ok(()));
    assert!(gate.ledger().is_empty(), "a running dial holds no place");
    assert_eq!(
        dialed(&mut gate, 1, peer, &to, Endpoint::Listener),
        Err(Refusal::PerPeer)
    );
    assert!(gate.ledger().is_empty(), "a refusal charges nothing");
}

#[test]
fn a_dial_that_a_peer_asked_for_is_refused_when_its_address_has_no_ip_of_that_peer() {
    let circuit = format!(
        "/ip4/198.51.100.7/tcp/4001/p2p/{}/p2p-circuit",
        PeerId::random()
    );
    for text in ["/dns4/example.invalid/tcp/4001", "/memory/7", &circuit] {
        let mut gate = gate(WIDE, []);
        assert_eq!(
            dialed(
                &mut gate,
                1,
                PeerId::random(),
                &address(text),
                Endpoint::Listener
            ),
            Err(Refusal::NoSourceAddress),
            "{text}"
        );
        assert!(gate.ledger().is_empty(), "{text}");
    }

    // This node's own dial through a relay is taken, and charges nobody.
    let mut gate = gate(WIDE, []);
    let pending = gate.handle_pending_outbound_connection(
        id(1),
        None,
        &[address(&circuit)],
        Endpoint::Dialer,
    );
    assert_eq!(verdict(pending), Ok(()));
    assert_eq!(
        dialed(
            &mut gate,
            1,
            PeerId::random(),
            &address(&circuit),
            Endpoint::Dialer
        ),
        Ok(())
    );
    assert_eq!(gate.ledger().established_incoming(), 0);
}
