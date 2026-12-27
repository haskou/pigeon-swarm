// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake slots by transport: a QUIC handshake takes a slot and a share of
//! its own, because its source address is a claim until the handshake ends, and
//! it meets the combined share of its source only then.

use std::{collections::HashSet, time::Duration};

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};

use super::{ConnectionLedger, GateLimits, Refusal};
use crate::connection_gate::source_prefix::PrefixLengths;

/// The shares of the defaults, with a pool for each transport that no share fills
/// alone, and no limit per peer in the way.
const LIMITS: GateLimits = GateLimits {
    max_pending_incoming: 40,
    max_pending_quic: 50,
    max_established_incoming: 100,
    max_established_per_peer: 100,
    max_incoming_per_prefix: 16,
    max_pending_per_prefix: 8,
    max_pending_per_ipv6_48: 8,
    max_incoming_per_ipv6_48: 16,
    max_pending_per_ipv6_32: 32,
    max_incoming_per_ipv6_32: 64,
    peer_reserved_slots: 0,
    handshake_timeout: Duration::from_secs(5),
    prefixes: match PrefixLengths::new(32, 56) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("valid prefix lengths"),
    },
};

const TCP: &str = "tcp/40000";
const QUIC: &str = "udp/40000/quic-v1";

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn ledger() -> ConnectionLedger {
    ConnectionLedger::new(LIMITS, HashSet::new())
}

/// The address `host` over `transport`.
fn over(host: &str, transport: &str) -> Multiaddr {
    format!("{host}/{transport}").parse().unwrap()
}

/// IPv4 address number `n`, a source prefix of its own.
fn source(n: usize) -> String {
    format!("/ip4/198.51.{}.{}", n / 250, n % 250 + 1)
}

/// One way to come from one source: the address of its `n`th connection, the
/// handshakes and the connections that the source may hold, and the refusals
/// that name them.
struct Source {
    level: &'static str,
    address: fn(usize) -> String,
    handshakes: usize,
    connections: usize,
    handshake_refusal: Refusal,
    connection_refusal: Refusal,
}

const SOURCES: [Source; 4] = [
    Source {
        level: "an IPv4 address",
        address: |_| "/ip4/203.0.113.7".to_owned(),
        handshakes: 8,
        connections: 16,
        handshake_refusal: Refusal::PendingPerPrefix,
        connection_refusal: Refusal::PerPrefix,
    },
    Source {
        level: "an IPv6 /56",
        address: |n| format!("/ip6/2001:db8:1:{n:x}::1"),
        handshakes: 8,
        connections: 16,
        handshake_refusal: Refusal::PendingPerPrefix,
        connection_refusal: Refusal::PerPrefix,
    },
    Source {
        level: "an IPv6 /48",
        address: |n| format!("/ip6/2001:db8:1:{n:x}00::1"),
        handshakes: 8,
        connections: 16,
        handshake_refusal: Refusal::PendingPerSite,
        connection_refusal: Refusal::PerSite,
    },
    Source {
        level: "an IPv6 /32",
        address: |n| format!("/ip6/2001:db8:{n:x}::1"),
        handshakes: 32,
        connections: 64,
        handshake_refusal: Refusal::PendingPerAllocation,
        connection_refusal: Refusal::PerAllocation,
    },
];

/// Fills the handshake share of `source` over `transport` with the connections
/// from number `first` up, and shows that the next one is refused for the share.
fn fill_share(ledger: &mut ConnectionLedger, source: &Source, transport: &str, first: usize) {
    for n in 0..source.handshakes {
        assert_eq!(
            ledger.admit_pending(id(first + n), &over(&(source.address)(n), transport)),
            Ok(()),
            "handshake {n} of {} over {transport}",
            source.level
        );
    }
    let next = over(&(source.address)(source.handshakes), transport);
    assert_eq!(
        ledger.admit_pending(id(first + source.handshakes), &next),
        Err(source.handshake_refusal),
        "{} over {transport}",
        source.level
    );
}

/// Opens connection `n` from `host` over QUIC and ends its handshake.
fn establish_quic(ledger: &mut ConnectionLedger, n: usize, host: &str) -> Result<(), Refusal> {
    assert_eq!(ledger.admit_pending(id(n), &over(host, QUIC)), Ok(()));
    ledger.admit_established_inbound(id(n), PeerId::random())
}

// ---------------------------------------------------------------- the pools

#[test]
fn a_full_quic_pool_leaves_every_tcp_slot_free() {
    let mut ledger = ledger();
    for n in 0..50 {
        assert_eq!(
            ledger.admit_pending(id(n), &over(&source(n), QUIC)),
            Ok(()),
            "QUIC handshake {n}"
        );
    }
    for n in 100..140 {
        assert_eq!(
            ledger.admit_pending(id(n), &over(&source(n), TCP)),
            Ok(()),
            "TCP handshake {n}"
        );
    }
    assert_eq!((ledger.pending_incoming(), ledger.pending_quic()), (40, 50));
}

#[test]
fn a_full_tcp_pool_leaves_every_quic_slot_free() {
    let mut ledger = ledger();
    for n in 0..40 {
        assert_eq!(
            ledger.admit_pending(id(n), &over(&source(n), TCP)),
            Ok(()),
            "TCP handshake {n}"
        );
    }
    assert_eq!(
        ledger.admit_pending(id(40), &over(&source(40), TCP)),
        Err(Refusal::PendingIncoming)
    );
    for n in 100..150 {
        assert_eq!(
            ledger.admit_pending(id(n), &over(&source(n), QUIC)),
            Ok(()),
            "QUIC handshake {n}"
        );
    }
    assert_eq!((ledger.pending_incoming(), ledger.pending_quic()), (40, 50));
}

#[test]
fn the_quic_pool_refuses_at_its_cap_and_not_one_below() {
    let mut ledger = ledger();
    for n in 0..50 {
        assert_eq!(ledger.admit_pending(id(n), &over(&source(n), QUIC)), Ok(()));
    }
    assert_eq!(
        ledger.admit_pending(id(50), &over(&source(50), QUIC)),
        Err(Refusal::PendingQuic)
    );
    assert_eq!(ledger.pending_quic(), 50);
    // A refusal records nothing: one slot given back takes one handshake.
    ledger.forget(id(0));
    assert_eq!(
        ledger.admit_pending(id(51), &over(&source(50), QUIC)),
        Ok(())
    );
    assert_eq!(
        ledger.admit_pending(id(52), &over(&source(51), QUIC)),
        Err(Refusal::PendingQuic)
    );
}

// --------------------------------------------------------------- the shares

#[test]
fn quic_handshakes_that_claim_an_address_leave_its_tcp_share_free() {
    for source in &SOURCES {
        let mut ledger = ledger();
        fill_share(&mut ledger, source, QUIC, 0);
        fill_share(&mut ledger, source, TCP, 1_000);
    }
}

#[test]
fn one_source_holds_its_share_of_the_quic_pool() {
    for source in &SOURCES {
        let mut ledger = ledger();
        fill_share(&mut ledger, source, QUIC, 0);
        // Another source is not affected, and the refused handshake is not counted.
        assert_eq!(
            ledger.admit_pending(id(1_000), &over("/ip4/192.0.2.1", QUIC)),
            Ok(()),
            "{}",
            source.level
        );
        for n in 0..source.handshakes {
            ledger.forget(id(n));
        }
        ledger.forget(id(1_000));
        assert!(ledger.is_empty(), "{}", source.level);
    }
}

#[test]
fn a_quic_connection_meets_the_combined_share_when_its_handshake_ends() {
    for source in &SOURCES {
        let mut ledger = ledger();
        for n in 0..source.connections {
            assert_eq!(
                establish_quic(&mut ledger, n, &(source.address)(n)),
                Ok(()),
                "connection {n} of {}",
                source.level
            );
        }
        let next = (source.address)(source.connections);
        assert_eq!(
            establish_quic(&mut ledger, 1_000, &next),
            Err(source.connection_refusal),
            "{}",
            source.level
        );
        assert_eq!(ledger.established_incoming(), source.connections);
        // The combined share is one count: a TCP connection finds it full too.
        assert_eq!(
            ledger.admit_pending(id(1_001), &over(&next, TCP)),
            Err(source.connection_refusal),
            "{}",
            source.level
        );
        for n in 0..source.connections {
            ledger.forget(id(n));
        }
        assert!(ledger.is_empty(), "{} left a count", source.level);
    }
}

#[test]
fn a_quic_handshake_gives_its_slot_back_when_it_ends_fails_or_is_refused() {
    // It ends: the slot is free at once, the connection is counted until it closes.
    let mut done = ledger();
    assert_eq!(establish_quic(&mut done, 1, "/ip4/203.0.113.7"), Ok(()));
    assert_eq!((done.pending_quic(), done.established_incoming()), (0, 1));
    assert!(!done.is_empty());
    done.forget(id(1));
    assert!(done.is_empty(), "a closed connection left a count");

    // It fails or runs out of time.
    let mut failed = ledger();
    let remote = over("/ip4/203.0.113.7", QUIC);
    assert_eq!(failed.admit_pending(id(1), &remote), Ok(()));
    assert_eq!(failed.pending_quic(), 1);
    assert!(!failed.is_empty());
    failed.forget(id(1));
    assert!(failed.is_empty(), "a failed handshake left a count");

    // It ends and is refused, for the total or for its peer.
    for (limits, refusal) in [
        (
            GateLimits {
                max_established_incoming: 0,
                ..LIMITS
            },
            Refusal::EstablishedIncoming,
        ),
        (
            GateLimits {
                max_established_per_peer: 0,
                ..LIMITS
            },
            Refusal::PerPeer,
        ),
    ] {
        let mut refused = ConnectionLedger::new(limits, HashSet::new());
        assert_eq!(
            establish_quic(&mut refused, 1, "/ip4/203.0.113.7"),
            Err(refusal)
        );
        assert!(refused.is_empty(), "{refusal:?} left a count");
    }
}

// ------------------------------------------------------- which slot is taken

#[test]
fn an_address_that_is_not_tcp_takes_a_quic_slot() {
    for transport in ["udp/4001", "udp/4001/quic", "udp/4001/quic-v1", "sctp/4001"] {
        let mut ledger = ledger();
        assert_eq!(
            ledger.admit_pending(id(1), &over("/ip4/203.0.113.7", transport)),
            Ok(())
        );
        assert_eq!(
            (ledger.pending_incoming(), ledger.pending_quic()),
            (0, 1),
            "{transport}"
        );
    }
    let mut ledger = ledger();
    assert_eq!(
        ledger.admit_pending(id(1), &over("/ip6/2001:db8::1", TCP)),
        Ok(())
    );
    assert_eq!((ledger.pending_incoming(), ledger.pending_quic()), (1, 0));
}

#[test]
fn an_address_without_an_ip_takes_no_quic_slot() {
    let mut ledger = ledger();
    for remote in ["/memory/7", "/dns4/node.example/udp/4001/quic-v1"] {
        assert_eq!(
            ledger.admit_pending(id(1), &remote.parse().unwrap()),
            Err(Refusal::NoSourceAddress)
        );
    }
    assert!(ledger.is_empty());
}
