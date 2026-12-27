// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake slots kept for listed addresses: two for each address, that nobody else
//! can take or use up, outside the shares of a source prefix until the handshake is done.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol, swarm::ConnectionId};

use super::{ConnectionLedger, GateConfig, GateLimits, ListedSources, Refusal};
use crate::connection_gate::source_prefix::PrefixLengths;

/// The defaults of the node, with an IPv4 prefix of 24 bits, so that a listed IPv4
/// address has strangers in its prefix too.
const LIMITS: GateLimits = GateLimits {
    max_pending_incoming: 128,
    max_pending_quic: 256,
    max_established_incoming: 118,
    max_established_per_peer: 8,
    max_incoming_per_prefix: 16,
    max_pending_per_prefix: 8,
    max_pending_per_ipv6_48: 8,
    max_incoming_per_ipv6_48: 16,
    max_pending_per_ipv6_32: 32,
    max_incoming_per_ipv6_32: 64,
    peer_reserved_slots: 0,
    handshake_timeout: Duration::from_secs(5),
    prefixes: match PrefixLengths::new(24, 56) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("valid prefix lengths"),
    },
};

/// The one listed address of most tests.
const LISTED: &str = "/ip4/203.0.113.7";
/// The number of the first connection of [`fill_open_slots`], above every other one here.
const FLOOD: usize = 10_000;

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// `host` on TCP, from a port that no list names.
fn tcp(host: &str) -> Multiaddr {
    address(&format!("{host}/tcp/55555"))
}

fn quic(host: &str) -> Multiaddr {
    address(&format!("{host}/udp/55555/quic-v1"))
}

/// The list of `hosts`, each at the port 4001.
fn list(hosts: &[&str]) -> ListedSources {
    let addresses: Vec<Multiaddr> = hosts
        .iter()
        .map(|host| address(&format!("{host}/tcp/4001")))
        .collect();
    ListedSources::from_addresses(&addresses)
}

fn ledger(limits: GateLimits, listed: &[&str]) -> ConnectionLedger {
    ConnectionLedger::from_config(GateConfig {
        limits,
        configured_peers: HashSet::new(),
        listed_sources: list(listed),
        max_waiting_quic: 256,
    })
}

/// A stranger far from every address of these tests, in a prefix that no more than eight
/// numbers share.
fn stranger(n: usize) -> Multiaddr {
    let prefix = u32::try_from(n / 8).unwrap();
    let host = Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 1)) + (prefix << 8));
    Multiaddr::from(host).with(Protocol::Tcp(40_000))
}

/// Admits strangers until one is refused, for the pool and not for a share. How many hold
/// a slot.
fn fill_open_slots(ledger: &mut ConnectionLedger) -> usize {
    for n in 0..1_000 {
        if let Err(refusal) = ledger.admit_pending(id(FLOOD + n), &stranger(n)) {
            assert_eq!(refusal, Refusal::PendingIncoming, "after {n} strangers");
            return n;
        }
    }
    panic!("the open slots never fill");
}

/// `count` handshakes from `host`, numbered from `first`, all get a slot.
fn admit(ledger: &mut ConnectionLedger, host: &str, first: usize, count: usize) {
    for n in first..first + count {
        assert_eq!(
            ledger.admit_pending(id(n), &tcp(host)),
            Ok(()),
            "{host} {n}"
        );
    }
}

/// Finishes connection `n` with a fresh peer.
fn finish(ledger: &mut ConnectionLedger, n: usize) -> Result<(), Refusal> {
    ledger.admit_established_inbound(id(n), PeerId::random())
}

/// Ends the handshake with this number; the peer holds the most connections allowed.
type Ending = fn(&mut ConnectionLedger, usize, PeerId);

/// A listed address and the strangers of the prefix that holds it, at one level.
struct Neighbours {
    level: &'static str,
    listed: &'static str,
    stranger: fn(usize) -> String,
    pending_refusal: Refusal,
    combined_refusal: Refusal,
}

const LISTED_IPV6: &str = "/ip6/2001:db8:1:ab00::7";

const NEIGHBOURS: [Neighbours; 4] = [
    Neighbours {
        level: "an IPv4 /24",
        listed: LISTED,
        stranger: |n| format!("/ip4/203.0.113.{}", 100 + n),
        pending_refusal: Refusal::PendingPerPrefix,
        combined_refusal: Refusal::PerPrefix,
    },
    Neighbours {
        level: "an IPv6 /56",
        listed: LISTED_IPV6,
        stranger: |n| format!("/ip6/2001:db8:1:ab{n:02x}::1"),
        pending_refusal: Refusal::PendingPerPrefix,
        combined_refusal: Refusal::PerPrefix,
    },
    Neighbours {
        level: "an IPv6 /48",
        listed: LISTED_IPV6,
        // Four in each /56, so that no /56 is full.
        stranger: |n| format!("/ip6/2001:db8:1:{:x}00::1", 1 + n / 4),
        pending_refusal: Refusal::PendingPerSite,
        combined_refusal: Refusal::PerSite,
    },
    Neighbours {
        level: "an IPv6 /32",
        listed: LISTED_IPV6,
        // Four in each /48, so that no /48 is full.
        stranger: |n| format!("/ip6/2001:db8:{:x}::1", 0x100 + n / 4),
        pending_refusal: Refusal::PendingPerAllocation,
        combined_refusal: Refusal::PerAllocation,
    },
];

/// Handshakes of strangers of `neighbours` until one is refused for the handshake share.
fn fill_handshake_share(ledger: &mut ConnectionLedger, neighbours: &Neighbours) {
    for n in 0..100 {
        let source = tcp(&(neighbours.stranger)(n));
        if let Err(refusal) = ledger.admit_pending(id(FLOOD + n), &source) {
            assert_eq!(refusal, neighbours.pending_refusal, "{}", neighbours.level);
            return;
        }
    }
    panic!("the handshake share of {} never fills", neighbours.level);
}

/// Finished connections of strangers of `neighbours` until one is refused at its start
/// for the combined share. How many there are.
fn fill_combined_share(ledger: &mut ConnectionLedger, neighbours: &Neighbours) -> usize {
    for n in 0..100 {
        let source = tcp(&(neighbours.stranger)(n));
        if let Err(refusal) = ledger.admit_pending(id(FLOOD + n), &source) {
            assert_eq!(refusal, neighbours.combined_refusal, "{}", neighbours.level);
            return n;
        }
        assert_eq!(
            finish(ledger, FLOOD + n),
            Ok(()),
            "{} {n}",
            neighbours.level
        );
    }
    panic!("the combined share of {} never fills", neighbours.level);
}

#[test]
fn a_listed_address_gets_a_slot_from_another_port_while_strangers_hold_every_open_slot() {
    let mut ledger = ledger(LIMITS, &[LISTED]);
    let strangers = fill_open_slots(&mut ledger);
    assert_eq!(ledger.admit_pending(id(1), &tcp(LISTED)), Ok(()));
    assert_eq!(ledger.pending_incoming(), strangers + 1);
    assert_eq!(
        ledger.admit_pending(id(2), &stranger(strangers)),
        Err(Refusal::PendingIncoming)
    );
}

#[test]
fn strangers_stop_at_the_pool_less_two_for_each_listed_address() {
    let hosts: Vec<String> = (1..=8).map(|n| format!("/ip4/203.0.113.{n}")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    for (addresses, open) in [(0, 128), (1, 126), (8, 112)] {
        let mut ledger = ledger(LIMITS, &hosts[..addresses]);
        assert_eq!(fill_open_slots(&mut ledger), open, "{addresses} addresses");
    }
}

#[test]
fn the_slots_that_a_listed_address_uses_take_none_of_the_open_ones() {
    let mut ledger = ledger(LIMITS, &[LISTED]);
    admit(&mut ledger, LISTED, 1, 2);
    assert_eq!(fill_open_slots(&mut ledger), 126);
    assert_eq!(ledger.pending_incoming(), 128);
}

#[test]
fn one_listed_address_never_takes_the_slots_of_another() {
    let other = "/ip4/192.0.2.9";
    let mut ledger = ledger(LIMITS, &[LISTED, other]);
    fill_open_slots(&mut ledger);
    for (host, first) in [(LISTED, 1), (other, 11)] {
        admit(&mut ledger, host, first, 2);
        assert_eq!(
            ledger.admit_pending(id(first + 2), &tcp(host)),
            Err(Refusal::PendingIncoming),
            "{host}"
        );
    }
}

#[test]
fn beyond_its_slots_a_listed_address_is_a_stranger() {
    let mut ledger = ledger(LIMITS, &[LISTED]);
    // Two slots of its own, then the share of its prefix.
    admit(&mut ledger, LISTED, 1, 2 + 8);
    assert_eq!(
        ledger.admit_pending(id(11), &tcp(LISTED)),
        Err(Refusal::PendingPerPrefix)
    );
}

#[test]
fn two_listed_peers_behind_one_address_count_as_one() {
    let peers: Vec<Multiaddr> = [4001, 4002]
        .iter()
        .map(|port| address(&format!("{LISTED}/tcp/{port}/p2p/{}", PeerId::random())))
        .collect();
    assert_eq!(ListedSources::from_addresses(&peers).reserve(), 2);
}

#[test]
fn only_the_address_itself_and_its_ipv4_mapped_form_are_listed() {
    let rows = [
        ("/ip4/192.0.2.45", "/ip4/192.0.2.45", true),
        ("/ip4/192.0.2.45", "/ip6/::ffff:192.0.2.45", true),
        ("/ip6/::ffff:192.0.2.45", "/ip4/192.0.2.45", true),
        (LISTED_IPV6, LISTED_IPV6, true),
        ("/ip6/2002:c000:22d::1", "/ip6/2002:c000:22d::1", true),
        // The neighbours: the same /64, the same /56, the next IPv4 address.
        (LISTED_IPV6, "/ip6/2001:db8:1:ab00::8", false),
        (LISTED_IPV6, "/ip6/2001:db8:1:ab01::7", false),
        ("/ip4/192.0.2.45", "/ip4/192.0.2.46", false),
        // 6to4, Teredo and NAT64 of the listed IPv4 address, and the other way round.
        ("/ip4/192.0.2.45", "/ip6/2002:c000:22d::1", false),
        (
            "/ip4/192.0.2.45",
            "/ip6/2001:0:4136:e378:8000:63bf:3fff:fdd2",
            false,
        ),
        ("/ip4/192.0.2.45", "/ip6/64:ff9b::c000:22d", false),
        ("/ip6/2002:c000:22d::1", "/ip4/192.0.2.45", false),
    ];
    let wrong: Vec<_> = rows
        .iter()
        .filter(|(listed, source, kept)| {
            let mut ledger = ledger(LIMITS, &[listed]);
            fill_open_slots(&mut ledger);
            ledger.admit_pending(id(1), &tcp(source)).is_ok() != *kept
        })
        .collect();
    assert!(wrong.is_empty(), "listed, source, slot kept: {wrong:#?}");
}

#[test]
fn strangers_in_the_prefix_of_a_listed_address_cannot_use_up_its_slots() {
    for neighbours in &NEIGHBOURS {
        // The limits of a private network with 8 listed peers and with 1.
        for places in [8, 15] {
            let case = format!("{}, {places} places", neighbours.level);
            let mut ledger = ledger(LIMITS.within(places), &[neighbours.listed]);
            fill_handshake_share(&mut ledger, neighbours);
            for n in 1..=2 {
                assert_eq!(
                    ledger.admit_pending(id(n), &tcp(neighbours.listed)),
                    Ok(()),
                    "{case}"
                );
                assert_eq!(finish(&mut ledger, n), Ok(()), "{case}");
            }
        }
    }
}

#[test]
fn a_finished_connection_of_a_listed_address_still_meets_the_share_of_its_prefix() {
    for neighbours in &NEIGHBOURS {
        let level = neighbours.level;
        let mut ledger = ledger(LIMITS, &[neighbours.listed]);
        let held = fill_combined_share(&mut ledger, neighbours);
        let listed = tcp(neighbours.listed);
        assert_eq!(ledger.admit_pending(id(1), &listed), Ok(()), "{level}");
        assert_eq!(
            finish(&mut ledger, 1),
            Err(neighbours.combined_refusal),
            "{level}"
        );
        // Its slot is back: two more handshakes fit, and the third is a stranger.
        admit(&mut ledger, neighbours.listed, 2, 2);
        assert_eq!(
            ledger.admit_pending(id(4), &listed),
            Err(neighbours.combined_refusal),
            "{level}"
        );
        // One finished connection less, and the next one of the listed address fits.
        ledger.forget(id(FLOOD));
        assert_eq!(finish(&mut ledger, 2), Ok(()), "{level}");
        assert_eq!(ledger.established_incoming(), held, "{level}");
        assert_eq!(
            finish(&mut ledger, 3),
            Err(neighbours.combined_refusal),
            "{level}"
        );
    }
}

#[test]
fn an_open_handshake_is_refused_when_a_listed_connection_took_the_last_place_of_the_prefix() {
    let neighbour = "/ip4/203.0.113.200";
    let mut ledger = ledger(
        GateLimits {
            max_incoming_per_prefix: 2,
            max_pending_per_prefix: 2,
            ..LIMITS
        },
        &[LISTED],
    );
    admit(&mut ledger, neighbour, 1, 1);
    admit(&mut ledger, LISTED, 2, 2);
    // Two finished connections, the cap of the prefix, beside a handshake in progress.
    assert_eq!(finish(&mut ledger, 2), Ok(()));
    assert_eq!(finish(&mut ledger, 3), Ok(()));
    assert_eq!(finish(&mut ledger, 1), Err(Refusal::PerPrefix));
    assert_eq!(ledger.pending_incoming(), 0);
    for n in 1..=3 {
        ledger.forget(id(n));
    }
    assert!(ledger.is_empty());
}

#[test]
fn a_reserved_slot_is_free_again_after_a_failed_a_refused_and_a_finished_handshake() {
    let full = PeerId::random();
    let endings: [(&str, Ending); 4] = [
        ("failed", |ledger, n, _| ledger.forget(id(n))),
        ("failed, reported twice", |ledger, n, _| {
            ledger.forget(id(n));
            ledger.forget(id(n));
        }),
        ("refused", |ledger, n, full| {
            assert_eq!(
                ledger.admit_established_inbound(id(n), full),
                Err(Refusal::PerPeer)
            );
        }),
        ("finished", |ledger, n, _| {
            assert_eq!(finish(ledger, n), Ok(()));
        }),
    ];
    for (ending, end) in endings {
        let mut ledger = ledger(LIMITS, &[LISTED]);
        for n in 0..8 {
            ledger
                .admit_established_outbound(id(100 + n), full)
                .unwrap();
        }
        fill_open_slots(&mut ledger);
        admit(&mut ledger, LISTED, 1, 2);
        // One slot back lets one more in, and not two.
        end(&mut ledger, 1, full);
        admit(&mut ledger, LISTED, 3, 1);
        assert_eq!(
            ledger.admit_pending(id(4), &tcp(LISTED)),
            Err(Refusal::PendingIncoming),
            "{ending}"
        );
        // Both slots back let two in, and not three.
        end(&mut ledger, 2, full);
        end(&mut ledger, 3, full);
        admit(&mut ledger, LISTED, 5, 2);
        assert_eq!(
            ledger.admit_pending(id(7), &tcp(LISTED)),
            Err(Refusal::PendingIncoming),
            "{ending}"
        );
    }
}

#[test]
fn the_end_of_a_listed_handshake_gives_back_nothing_of_the_share_of_strangers() {
    let endings: [fn(&mut ConnectionLedger); 2] = [
        |ledger| ledger.forget(id(1)),
        |ledger| assert_eq!(finish(ledger, 1), Ok(())),
    ];
    for end in endings {
        let mut ledger = ledger(LIMITS, &[LISTED]);
        fill_handshake_share(&mut ledger, &NEIGHBOURS[0]);
        assert_eq!(ledger.admit_pending(id(1), &tcp(LISTED)), Ok(()));
        end(&mut ledger);
        assert_eq!(
            ledger.admit_pending(id(2), &tcp("/ip4/203.0.113.200")),
            Err(Refusal::PendingPerPrefix)
        );
    }
}

#[test]
fn a_quic_connection_that_claims_a_listed_address_takes_no_reserved_slot() {
    let mut full = ledger(
        GateLimits {
            max_pending_quic: 1,
            ..LIMITS
        },
        &[LISTED],
    );
    full.admit_pending(id(1), &quic("/ip4/192.0.2.9")).unwrap();
    assert_eq!(
        full.admit_pending(id(2), &quic(LISTED)),
        Err(Refusal::PendingQuic)
    );

    let mut ledger = ledger(LIMITS, &[LISTED]);
    fill_open_slots(&mut ledger);
    for n in 1..=8 {
        assert_eq!(ledger.admit_pending(id(n), &quic(LISTED)), Ok(()));
    }
    assert_eq!(
        ledger.admit_pending(id(9), &quic(LISTED)),
        Err(Refusal::PendingPerPrefix)
    );
    assert_eq!(ledger.pending_quic(), 8);
    admit(&mut ledger, LISTED, 10, 2);
}

#[test]
fn a_ledger_that_holds_only_a_reserved_slot_is_not_empty() {
    let mut ledger = ledger(LIMITS, &[LISTED]);
    assert!(ledger.is_empty());
    admit(&mut ledger, LISTED, 1, 1);
    assert!(!ledger.is_empty());
    ledger.forget(id(1));
    assert!(ledger.is_empty());
}

#[test]
fn the_list_prints_its_length_and_no_address() {
    let listed = list(&[LISTED, LISTED_IPV6]);
    assert_eq!(format!("{listed:?}"), "ListedSources(2 addresses)");
    let gate = GateConfig {
        limits: LIMITS,
        configured_peers: HashSet::new(),
        listed_sources: listed,
        max_waiting_quic: 256,
    };
    let shown = format!("{gate:?}");
    let ipv4: IpAddr = Ipv4Addr::new(203, 0, 113, 7).into();
    for form in [&ipv4.to_string(), "2001:db8", "ab00"] {
        assert!(!shown.contains(form), "{shown} shows {form}");
    }
}
