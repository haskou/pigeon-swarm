// SPDX-License-Identifier: AGPL-3.0-only
//! The two rules that keep the gate from being filled by a few sources: the
//! share of the handshake pool that one source prefix may hold, and the
//! established slots that stay free for the configured peers.

use std::time::Duration;

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};

use super::{ConnectionLedger, GateLimits, Refusal};
use crate::connection_gate::source_prefix::PrefixLengths;

/// The defaults of the node: a pool of 128 handshakes and 128 established
/// slots, 16 connections and 8 handshakes per source prefix, a reserve of 15.
const DEFAULTS: GateLimits = GateLimits {
    max_pending_incoming: 128,
    max_pending_quic: 256,
    max_established_incoming: 128,
    max_established_per_peer: 4,
    max_incoming_per_prefix: 16,
    max_pending_per_prefix: 8,
    max_pending_per_ipv6_48: 8,
    max_incoming_per_ipv6_48: 16,
    max_pending_per_ipv6_32: 32,
    max_incoming_per_ipv6_32: 64,
    peer_reserved_slots: 15,
    handshake_timeout: Duration::from_secs(5),
    prefixes: match PrefixLengths::new(32, 56) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("valid prefix lengths"),
    },
};

/// A small gate: 4 established slots, a reserve of up to 2, 4 per prefix.
const SMALL: GateLimits = GateLimits {
    max_pending_incoming: 12,
    max_established_incoming: 4,
    max_established_per_peer: 4,
    max_incoming_per_prefix: 4,
    max_pending_per_prefix: 3,
    peer_reserved_slots: 2,
    ..DEFAULTS
};

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

/// An address of source prefix number `n` (an IPv4 address of its own).
fn source(n: usize) -> Multiaddr {
    format!("/ip4/198.51.{}.{}/tcp/40000", n / 250, n % 250 + 1)
        .parse()
        .unwrap()
}

fn peers(count: usize) -> Vec<PeerId> {
    (0..count).map(|_| PeerId::random()).collect()
}

fn ledger_with(limits: GateLimits, configured: &[PeerId]) -> ConnectionLedger {
    ConnectionLedger::new(limits, configured.iter().copied().collect())
}

/// Admits a connection from source `n` that completes its handshake as `peer`.
fn establish(
    ledger: &mut ConnectionLedger,
    connection: usize,
    n: usize,
    peer: PeerId,
) -> Result<(), Refusal> {
    ledger.admit_pending(id(connection), &source(n))?;
    ledger.admit_established_inbound(id(connection), peer)
}

// ------------------------------------------------- pending share per prefix

#[test]
fn a_prefix_at_its_pending_share_is_refused_while_another_prefix_still_gets_in() {
    let mut ledger = ledger_with(DEFAULTS, &[]);
    for connection in 0..8 {
        ledger.admit_pending(id(connection), &source(1)).unwrap();
    }
    assert_eq!(
        ledger.admit_pending(id(8), &source(1)),
        Err(Refusal::PendingPerPrefix)
    );
    ledger.admit_pending(id(9), &source(2)).unwrap();
    assert_eq!(ledger.pending_incoming(), 9);
}

#[test]
fn eight_prefixes_at_their_pending_share_leave_a_ninth_its_handshake() {
    let mut ledger = ledger_with(DEFAULTS, &[]);
    let mut next = 0;
    for prefix in 0..8 {
        for _ in 0..8 {
            ledger.admit_pending(id(next), &source(prefix)).unwrap();
            next += 1;
        }
    }
    assert_eq!(ledger.pending_incoming(), 64);
    ledger.admit_pending(id(next), &source(8)).unwrap();
}

#[test]
fn it_takes_sixteen_prefixes_at_their_pending_share_to_fill_the_pool() {
    let mut ledger = ledger_with(DEFAULTS, &[]);
    let mut next = 0;
    for prefix in 0..16 {
        for _ in 0..8 {
            ledger.admit_pending(id(next), &source(prefix)).unwrap();
            next += 1;
        }
    }
    assert_eq!(ledger.pending_incoming(), 128);
    assert_eq!(
        ledger.admit_pending(id(next), &source(16)),
        Err(Refusal::PendingIncoming)
    );
}

#[test]
fn the_pending_share_counts_handshakes_only_and_frees_when_a_handshake_ends() {
    let mut ledger = ledger_with(SMALL, &[]);
    for connection in 0..3 {
        ledger.admit_pending(id(connection), &source(1)).unwrap();
    }
    assert_eq!(
        ledger.admit_pending(id(3), &source(1)),
        Err(Refusal::PendingPerPrefix)
    );
    // One handshake completes: it leaves the pending share, so another handshake
    // from the prefix fits, and the share is full again at three.
    ledger
        .admit_established_inbound(id(0), PeerId::random())
        .unwrap();
    ledger.admit_pending(id(3), &source(1)).unwrap();
    assert_eq!(
        ledger.admit_pending(id(4), &source(1)),
        Err(Refusal::PendingPerPrefix)
    );
    // A handshake that fails frees its place the same way.
    ledger.forget(id(1));
    ledger.admit_pending(id(4), &source(1)).unwrap();
}

#[test]
fn the_combined_share_still_binds_when_the_pending_share_is_not_reached() {
    let mut ledger = ledger_with(SMALL, &[]);
    for connection in 0..2 {
        establish(&mut ledger, connection, 1, PeerId::random()).unwrap();
    }
    ledger.admit_pending(id(2), &source(1)).unwrap();
    ledger.admit_pending(id(3), &source(1)).unwrap();
    // 2 established and 2 pending: the pending share (3) has room, the
    // combined share (4) has none.
    assert_eq!(
        ledger.admit_pending(id(4), &source(1)),
        Err(Refusal::PerPrefix)
    );
}

#[test]
fn the_pool_is_checked_before_the_pending_share_and_the_pending_share_before_the_combined_share() {
    let limits = GateLimits {
        max_pending_incoming: 2,
        max_pending_per_prefix: 1,
        max_incoming_per_prefix: 1,
        ..SMALL
    };
    let mut ledger = ledger_with(limits, &[]);
    ledger.admit_pending(id(0), &source(1)).unwrap();
    // Prefix 1 is at its pending share and its combined share: the pending
    // share is the refusal named.
    assert_eq!(
        ledger.admit_pending(id(1), &source(1)),
        Err(Refusal::PendingPerPrefix)
    );
    ledger.admit_pending(id(2), &source(2)).unwrap();
    // The pool is full, and prefix 1 is over its shares too: the pool is named.
    assert_eq!(
        ledger.admit_pending(id(3), &source(1)),
        Err(Refusal::PendingIncoming)
    );
}

#[test]
fn a_refused_handshake_leaves_no_pending_count_behind() {
    let mut ledger = ledger_with(SMALL, &[]);
    for connection in 0..3 {
        ledger.admit_pending(id(connection), &source(1)).unwrap();
    }
    assert!(ledger.admit_pending(id(3), &source(1)).is_err());
    for connection in 0..3 {
        ledger.forget(id(connection));
    }
    assert!(ledger.is_empty());
    // Three handshakes fit again: a leaked count would refuse the third.
    for connection in 10..13 {
        ledger.admit_pending(id(connection), &source(1)).unwrap();
    }
}

// ----------------------------------------------- reserve of established slots

#[test]
fn strangers_hold_the_established_slots_less_the_reserve_of_the_configured_peers() {
    let configured = peers(3);
    let mut ledger = ledger_with(SMALL, &configured);
    // The reserve is min(2, 3) = 2: strangers get 4 - 2 = 2 slots.
    establish(&mut ledger, 0, 1, PeerId::random()).unwrap();
    establish(&mut ledger, 1, 2, PeerId::random()).unwrap();
    assert_eq!(
        establish(&mut ledger, 2, 3, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    // A configured peer takes a reserved slot; so does a second one.
    establish(&mut ledger, 3, 4, configured[0]).unwrap();
    establish(&mut ledger, 4, 5, configured[1]).unwrap();
    assert_eq!(ledger.established_incoming(), 4);
    // The total binds the configured peers too.
    assert_eq!(
        establish(&mut ledger, 5, 6, configured[2]),
        Err(Refusal::EstablishedIncoming)
    );
}

#[test]
fn the_reserve_is_the_setting_or_the_number_of_configured_peers_when_that_is_fewer() {
    // One configured peer, a setting of 2: the reserve is 1, strangers get 3.
    let one = peers(1);
    let mut ledger = ledger_with(SMALL, &one);
    for n in 0..3 {
        establish(&mut ledger, n, n, PeerId::random()).unwrap();
    }
    assert_eq!(
        establish(&mut ledger, 3, 3, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    establish(&mut ledger, 4, 4, one[0]).unwrap();

    // Five configured peers, a setting of 2: the reserve is 2, not 5.
    let five = peers(5);
    let mut ledger = ledger_with(SMALL, &five);
    for n in 0..2 {
        establish(&mut ledger, n, n, PeerId::random()).unwrap();
    }
    assert_eq!(
        establish(&mut ledger, 2, 2, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
}

#[test]
fn with_no_configured_peer_strangers_keep_every_established_slot() {
    let mut ledger = ledger_with(SMALL, &[]);
    for n in 0..4 {
        establish(&mut ledger, n, n, PeerId::random()).unwrap();
    }
    assert_eq!(
        establish(&mut ledger, 4, 4, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
}

#[test]
fn a_setting_of_zero_reserves_nothing_whatever_the_peer_list() {
    let configured = peers(3);
    let mut ledger = ledger_with(
        GateLimits {
            peer_reserved_slots: 0,
            ..SMALL
        },
        &configured,
    );
    for n in 0..4 {
        establish(&mut ledger, n, n, PeerId::random()).unwrap();
    }
    assert_eq!(
        establish(&mut ledger, 4, 4, configured[0]),
        Err(Refusal::EstablishedIncoming)
    );
}

#[test]
fn a_reserved_slot_goes_by_the_authenticated_peer_id_and_not_by_the_address() {
    let configured = peers(2);
    let mut ledger = ledger_with(SMALL, &configured);
    establish(&mut ledger, 0, 1, PeerId::random()).unwrap();
    establish(&mut ledger, 1, 2, PeerId::random()).unwrap();
    // From one address, a connection that authenticates another key is a
    // stranger and is refused; the configured key from the same address gets
    // the reserved slot.
    assert_eq!(
        establish(&mut ledger, 2, 10, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    establish(&mut ledger, 3, 10, configured[0]).unwrap();
}

#[test]
fn a_stranger_that_closes_frees_a_stranger_slot_and_a_configured_peer_that_closes_does_not() {
    let configured = peers(2);
    let mut ledger = ledger_with(SMALL, &configured);
    establish(&mut ledger, 0, 1, PeerId::random()).unwrap();
    establish(&mut ledger, 1, 2, PeerId::random()).unwrap();
    establish(&mut ledger, 2, 3, configured[0]).unwrap();
    // A configured peer closing leaves the strangers at their limit.
    ledger.forget(id(2));
    assert_eq!(
        establish(&mut ledger, 3, 4, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    // A stranger closing frees its slot for another stranger.
    ledger.forget(id(0));
    establish(&mut ledger, 4, 5, PeerId::random()).unwrap();
}

#[test]
fn a_configured_peer_is_still_held_to_the_limit_per_peer() {
    let configured = peers(1);
    let mut ledger = ledger_with(
        GateLimits {
            max_established_per_peer: 1,
            ..SMALL
        },
        &configured,
    );
    establish(&mut ledger, 0, 1, configured[0]).unwrap();
    assert_eq!(
        establish(&mut ledger, 1, 2, configured[0]),
        Err(Refusal::PerPeer)
    );
}

#[test]
fn a_refused_established_connection_gives_back_both_of_its_prefix_counts() {
    let mut ledger = ledger_with(SMALL, &[]);
    for n in 0..4 {
        establish(&mut ledger, n, n, PeerId::random()).unwrap();
    }
    ledger.admit_pending(id(10), &source(9)).unwrap();
    assert_eq!(
        ledger.admit_established_inbound(id(10), PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    assert_eq!(ledger.pending_incoming(), 0);
    for n in 0..4 {
        ledger.forget(id(n));
    }
    assert!(ledger.is_empty());
}

#[test]
fn the_reserve_of_a_node_with_the_defaults_and_fifteen_peers_leaves_strangers_113_slots() {
    let configured = peers(15);
    let mut ledger = ledger_with(DEFAULTS, &configured);
    for n in 0..113 {
        establish(&mut ledger, n, n / 16, PeerId::random()).unwrap();
    }
    assert_eq!(
        establish(&mut ledger, 113, 8, PeerId::random()),
        Err(Refusal::EstablishedIncoming)
    );
    // 113 slots need ceil(113 / 16) = 8 prefixes of 16.
    for (index, peer) in configured.iter().enumerate() {
        establish(&mut ledger, 200 + index, 20 + index, *peer).unwrap();
    }
    assert_eq!(ledger.established_incoming(), 128);
    assert_eq!(
        establish(&mut ledger, 300, 40, configured[0]),
        Err(Refusal::EstablishedIncoming)
    );
}

// ------------------------------------------------------------ the empty check

#[test]
fn a_ledger_that_holds_an_established_connection_is_not_empty() {
    let configured = peers(1);
    let mut ledger = ledger_with(SMALL, &configured);
    assert!(ledger.is_empty());
    // The connection of a configured peer leaves no pending entry and no stranger.
    establish(&mut ledger, 1, 1, configured[0]).unwrap();
    assert!(!ledger.is_empty());
    ledger.forget(id(1));
    assert!(ledger.is_empty());

    establish(&mut ledger, 2, 2, PeerId::random()).unwrap();
    assert!(!ledger.is_empty());
    ledger.forget(id(2));
    assert!(ledger.is_empty());
}

#[test]
fn a_ledger_that_holds_a_pending_handshake_is_not_empty() {
    let mut ledger = ledger_with(SMALL, &[]);
    ledger.admit_pending(id(1), &source(1)).unwrap();
    assert!(!ledger.is_empty());
}
