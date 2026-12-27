// SPDX-License-Identifier: AGPL-3.0-only
//! The IPv6 levels of the ledger: the caps of one `/48` and one `/32` at both stages,
//! the order of the checks, that a refusal charges nothing, and that an IPv6 source
//! which embeds an IPv4 address is counted as that address alone.

use std::{collections::HashSet, net::Ipv6Addr, time::Duration};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol, swarm::ConnectionId};

use super::{ConnectionLedger, GateLimits, Refusal};
use crate::connection_gate::source_prefix::PrefixLengths;

/// Small caps that all differ: 2 per `/56`, 3 handshakes and 4 connections per `/48`,
/// 5 handshakes and 6 connections per `/32`.
const LIMITS: GateLimits = GateLimits {
    max_pending_incoming: 100,
    max_pending_quic: 100,
    max_established_incoming: 100,
    max_established_per_peer: 100,
    max_incoming_per_prefix: 2,
    max_pending_per_prefix: 2,
    max_pending_per_ipv6_48: 3,
    max_incoming_per_ipv6_48: 4,
    max_pending_per_ipv6_32: 5,
    max_incoming_per_ipv6_32: 6,
    peer_reserved_slots: 0,
    handshake_timeout: Duration::from_secs(5),
    prefixes: match PrefixLengths::new(32, 56) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("valid prefix lengths"),
    },
};

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn tcp(address: Ipv6Addr) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip6(address))
        .with(Protocol::Tcp(4001))
}

/// An address in the `/32` number `allocation` (`2001:db8::/32` and the ones after
/// it), the `/48` number `site` of it and the `/56` number `slash_56` of that.
fn native(allocation: u16, site: u16, slash_56: u8) -> Multiaddr {
    tcp(Ipv6Addr::new(
        0x2001,
        0x0db8 + allocation,
        site,
        u16::from(slash_56) << 8,
        0,
        0,
        0,
        1,
    ))
}

fn ledger(limits: GateLimits) -> ConnectionLedger {
    ConnectionLedger::new(limits, HashSet::new())
}

/// Moves connection `n` from its handshake to established, with a fresh peer.
fn establish(ledger: &mut ConnectionLedger, n: usize) {
    ledger
        .admit_established_inbound(id(n), PeerId::random())
        .unwrap();
}

#[test]
fn one_48_is_refused_at_its_handshake_cap_while_another_48_still_connects() {
    let mut ledger = ledger(LIMITS);
    for slash_56 in 0..3 {
        ledger
            .admit_pending(id(usize::from(slash_56)), &native(0, 1, slash_56))
            .unwrap();
    }
    assert_eq!(
        ledger.admit_pending(id(9), &native(0, 1, 3)),
        Err(Refusal::PendingPerSite)
    );
    ledger.admit_pending(id(10), &native(0, 2, 0)).unwrap();
}

#[test]
fn one_48_is_refused_at_its_combined_cap_while_another_48_still_connects() {
    let mut ledger = ledger(LIMITS);
    // Three established leave the handshake count at zero and the combined count at 3.
    for n in 0..3_u8 {
        ledger
            .admit_pending(id(usize::from(n)), &native(0, 1, n))
            .unwrap();
        establish(&mut ledger, usize::from(n));
    }
    ledger.admit_pending(id(3), &native(0, 1, 3)).unwrap();
    // The handshake cap (3) has room; the combined cap (4) has none.
    assert_eq!(
        ledger.admit_pending(id(4), &native(0, 1, 4)),
        Err(Refusal::PerSite)
    );
    ledger.admit_pending(id(5), &native(0, 2, 0)).unwrap();
}

#[test]
fn one_32_is_refused_at_its_handshake_cap_while_another_32_still_connects() {
    let mut ledger = ledger(LIMITS);
    // Two handshakes in each of three /48s: no /48 is full, the /32 holds 5.
    for (n, site) in [1_u16, 1, 2, 2, 3].into_iter().enumerate() {
        ledger
            .admit_pending(id(n), &native(0, site, u8::try_from(n % 2).unwrap()))
            .unwrap();
    }
    assert_eq!(
        ledger.admit_pending(id(9), &native(0, 4, 0)),
        Err(Refusal::PendingPerAllocation)
    );
    ledger.admit_pending(id(10), &native(1, 4, 0)).unwrap();
}

#[test]
fn one_32_is_refused_at_its_combined_cap_while_another_32_still_connects() {
    let mut ledger = ledger(LIMITS);
    // Two established in each of three /48s: 6 connections in the /32.
    for (n, site) in [1_u16, 1, 2, 2, 3, 3].into_iter().enumerate() {
        ledger
            .admit_pending(id(n), &native(0, site, u8::try_from(n % 2).unwrap()))
            .unwrap();
        establish(&mut ledger, n);
    }
    assert_eq!(
        ledger.admit_pending(id(9), &native(0, 4, 0)),
        Err(Refusal::PerAllocation)
    );
    ledger.admit_pending(id(10), &native(1, 4, 0)).unwrap();
}

#[test]
fn the_base_level_is_checked_before_the_48_level() {
    // The /56 is full (2 handshakes) and so is its /48 (3 handshakes): the /56 is named.
    let mut ledger = ledger(LIMITS);
    for n in 0..2 {
        ledger.admit_pending(id(n), &native(0, 1, 0)).unwrap();
    }
    ledger.admit_pending(id(2), &native(0, 1, 1)).unwrap();
    assert_eq!(
        ledger.admit_pending(id(3), &native(0, 1, 0)),
        Err(Refusal::PendingPerPrefix)
    );
}

#[test]
fn the_48_level_is_checked_before_the_32_level() {
    // The /48 and the /32 are both full at the handshake stage (3 of 3): the /48 is named.
    let mut ledger = ledger(GateLimits {
        max_pending_per_ipv6_32: 3,
        ..LIMITS
    });
    for slash_56 in 0..3 {
        ledger
            .admit_pending(id(usize::from(slash_56)), &native(0, 1, slash_56))
            .unwrap();
    }
    assert_eq!(
        ledger.admit_pending(id(9), &native(0, 1, 3)),
        Err(Refusal::PendingPerSite)
    );
}

#[test]
fn the_handshake_cap_of_a_level_is_checked_before_its_combined_cap() {
    // The /48 is full at both stages (3 handshakes, combined cap 3): the handshake cap is named.
    let mut ledger = ledger(GateLimits {
        max_incoming_per_ipv6_48: 3,
        ..LIMITS
    });
    for slash_56 in 0..3 {
        ledger
            .admit_pending(id(usize::from(slash_56)), &native(0, 1, slash_56))
            .unwrap();
    }
    assert_eq!(
        ledger.admit_pending(id(9), &native(0, 1, 3)),
        Err(Refusal::PendingPerSite)
    );
}

#[test]
fn a_refusal_charges_nothing_at_any_level() {
    let mut ledger = ledger(LIMITS);
    for (n, site) in [1_u16, 1, 2, 2, 3].into_iter().enumerate() {
        ledger
            .admit_pending(id(n), &native(0, site, u8::try_from(n % 2).unwrap()))
            .unwrap();
    }
    // The /32 is full: this connection passes its /56 and /48 and is refused there.
    for n in 20..30 {
        assert_eq!(
            ledger.admit_pending(id(n), &native(0, 4, 0)),
            Err(Refusal::PendingPerAllocation)
        );
    }
    // Had a refusal charged its /56 or /48, these would be refused for them.
    ledger.forget(id(0));
    ledger.forget(id(1));
    ledger.admit_pending(id(40), &native(0, 4, 0)).unwrap();
    ledger.admit_pending(id(41), &native(0, 4, 0)).unwrap();
    assert_eq!(
        ledger.admit_pending(id(42), &native(0, 4, 0)),
        Err(Refusal::PendingPerPrefix)
    );
}

#[test]
fn a_refused_promotion_gives_back_every_level() {
    let mut ledger = ledger(GateLimits {
        max_established_per_peer: 1,
        ..LIMITS
    });
    let peer = PeerId::random();
    ledger.admit_established_outbound(id(1), peer).unwrap();
    ledger.admit_pending(id(2), &native(0, 1, 0)).unwrap();
    assert_eq!(
        ledger.admit_established_inbound(id(2), peer),
        Err(Refusal::PerPeer)
    );
    ledger.forget(id(1));
    ledger.forget(id(2));
    assert!(ledger.is_empty());
}

#[test]
fn closing_every_connection_leaves_no_entry_at_any_level() {
    let mut ledger = ledger(LIMITS);
    for n in 0..4_u8 {
        ledger
            .admit_pending(id(usize::from(n)), &native(u16::from(n % 2), 1, n))
            .unwrap();
    }
    establish(&mut ledger, 0);
    establish(&mut ledger, 1);
    for n in 0..4 {
        ledger.forget(id(n));
    }
    assert!(ledger.is_empty());
}

#[test]
fn the_levels_of_equal_bits_keep_separate_counters() {
    // A base cut of 48 bits gives the base and the /48 level the same masked bits:
    // two connections must still fit the base share of 2, not count twice each.
    let mut ledger = ledger(GateLimits {
        prefixes: PrefixLengths::new(32, 48).unwrap(),
        ..LIMITS
    });
    ledger.admit_pending(id(0), &native(0, 1, 0)).unwrap();
    ledger.admit_pending(id(1), &native(0, 1, 1)).unwrap();
    assert_eq!(
        ledger.admit_pending(id(2), &native(0, 1, 2)),
        Err(Refusal::PendingPerPrefix)
    );
}

/// The five forms of the host 192.0.2.45: IPv4, IPv4-mapped, 6to4, Teredo and NAT64.
fn forms_of_one_host() -> [Multiaddr; 5] {
    [
        "/ip4/192.0.2.45/tcp/4001",
        "/ip6/::ffff:192.0.2.45/tcp/4001",
        "/ip6/2002:c000:22d::1/tcp/4001",
        "/ip6/2001:0:4136:e378:8000:63bf:3fff:fdd2/tcp/4001",
        "/ip6/64:ff9b::c000:22d/tcp/4001",
    ]
    .map(|text| text.parse().unwrap())
}

#[test]
fn native_and_translated_forms_of_one_ipv4_address_stop_together_at_its_ipv4_share() {
    let mut ledger = ledger(LIMITS);
    let forms = forms_of_one_host();
    ledger.admit_pending(id(0), &forms[0]).unwrap();
    ledger.admit_pending(id(1), &forms[2]).unwrap();
    for (n, form) in forms.iter().enumerate() {
        assert_eq!(
            ledger.admit_pending(id(10 + n), form),
            Err(Refusal::PendingPerPrefix),
            "{form}"
        );
    }
    // Another IPv4 address is untouched.
    ledger
        .admit_pending(id(20), &"/ip4/192.0.2.46/tcp/4001".parse().unwrap())
        .unwrap();
}

#[test]
fn a_translated_source_is_charged_no_48_and_no_32() {
    let mut ledger = ledger(LIMITS);
    // Eight hosts of 192.0.2.0/24 behind 6to4 share the /32 2002:c000::/32 as native
    // addresses, which holds 5 handshakes; folded, each is an IPv4 address.
    for host in 1..=8_u8 {
        let remote: Multiaddr = format!("/ip6/2002:c000:2{host:02x}::1/tcp/4001")
            .parse()
            .unwrap();
        ledger
            .admit_pending(id(usize::from(host)), &remote)
            .unwrap();
    }
    assert_eq!(ledger.pending_incoming(), 8);
}

#[test]
fn the_local_use_nat64_prefix_is_grouped_as_native_ipv6() {
    let mut ledger = ledger(LIMITS);
    // 64:ff9b:1::/48 is one /48: its handshake cap of 3 binds, whatever the hosts.
    for host in 0..3_u8 {
        let remote: Multiaddr = format!("/ip6/64:ff9b:1:{host}00::c000:22d/tcp/4001")
            .parse()
            .unwrap();
        ledger
            .admit_pending(id(usize::from(host)), &remote)
            .unwrap();
    }
    let fourth: Multiaddr = "/ip6/64:ff9b:1:300::c000:22e/tcp/4001".parse().unwrap();
    assert_eq!(
        ledger.admit_pending(id(9), &fourth),
        Err(Refusal::PendingPerSite)
    );
}
