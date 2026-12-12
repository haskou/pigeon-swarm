// SPDX-License-Identifier: AGPL-3.0-only
//! The registry as a map and a probe: what it hands out, what it refuses and
//! what returns when a lease is dropped. The probe is a double that names the
//! ports other processes hold, so no test depends on a free port of the host;
//! the probe of the operating system has its own tests at the end.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    sync::{Arc, Mutex},
};

use super::{OsProbe, PortError, PortProbe, PortProtocol, PortRegistry, scan_start};
use crate::config::PortRange;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The pairs that "another process" holds; the clones share them.
#[derive(Clone, Default)]
struct Busy(Arc<Mutex<HashSet<(PortProtocol, u16)>>>);

impl PortProbe for Busy {
    fn in_use(&self, _ip: IpAddr, protocol: PortProtocol, port: u16) -> bool {
        self.0.lock().unwrap().contains(&(protocol, port))
    }
}

fn registry_with_busy(busy: &[(PortProtocol, u16)]) -> PortRegistry {
    let probe = Busy::default();
    probe.0.lock().unwrap().extend(busy.iter().copied());
    PortRegistry::with_probe(Arc::new(probe))
}

/// Claims the pair and lets it go at once: the claim succeeds.
fn assert_claimable(registry: &PortRegistry, protocol: PortProtocol, port: u16) {
    drop(registry.claim(LOOPBACK, protocol, port).unwrap());
}

fn range(start: u32, end: u32) -> PortRange {
    PortRange::new(start, end).unwrap()
}

#[test]
fn an_allocated_port_lies_inside_the_range() {
    let registry = registry_with_busy(&[]);
    let range = range(2_000, 2_009);
    let leases: Vec<_> = (0..10)
        .map(|_| {
            registry
                .allocate(LOOPBACK, range, PortProtocol::Tcp)
                .unwrap()
        })
        .collect();
    for lease in &leases {
        assert!((range.start()..=range.end()).contains(&lease.port()));
    }
}

#[test]
fn allocation_hands_out_each_port_of_the_range_once_and_then_refuses() {
    let registry = registry_with_busy(&[]);
    let range = range(2_000, 2_002);
    let leases: Vec<_> = (0..3)
        .map(|_| {
            registry
                .allocate(LOOPBACK, range, PortProtocol::Tcp)
                .unwrap()
        })
        .collect();
    let ports: HashSet<u16> = leases.iter().map(super::PortLease::port).collect();
    assert_eq!(ports, HashSet::from([2_000, 2_001, 2_002]));
    assert_eq!(
        registry
            .allocate(LOOPBACK, range, PortProtocol::Tcp)
            .unwrap_err(),
        PortError::RangeExhausted {
            protocol: PortProtocol::Tcp,
            start: 2_000,
            end: 2_002
        }
    );
}

#[test]
fn allocation_finds_the_one_free_port_wherever_the_scan_starts() {
    let busy: Vec<_> = (2_000..=2_009)
        .filter(|port| *port != 2_007)
        .map(|port| (PortProtocol::Tcp, port))
        .collect();
    let lease = registry_with_busy(&busy)
        .allocate(LOOPBACK, range(2_000, 2_009), PortProtocol::Tcp)
        .unwrap();
    assert_eq!(lease.port(), 2_007);
}

#[test]
fn a_port_is_allocated_only_when_it_is_free_for_both_tcp_and_udp() {
    // 2000 is free for TCP and in use for UDP; 2001 is the other way round.
    let registry = registry_with_busy(&[(PortProtocol::Udp, 2_000), (PortProtocol::Tcp, 2_001)]);
    let range = range(2_000, 2_002);
    let tcp = registry
        .allocate(LOOPBACK, range, PortProtocol::Tcp)
        .unwrap();
    assert_eq!(tcp.port(), 2_002);
    let error = registry
        .allocate(LOOPBACK, range, PortProtocol::Udp)
        .unwrap_err();
    assert!(matches!(error, PortError::RangeExhausted { .. }), "{error}");
}

#[test]
fn a_port_held_for_one_protocol_is_not_allocated_for_the_other() {
    let registry = registry_with_busy(&[]);
    let range = range(2_000, 2_000);
    let tcp = registry
        .allocate(LOOPBACK, range, PortProtocol::Tcp)
        .unwrap();
    assert_eq!(tcp.port(), 2_000);
    assert!(
        registry
            .allocate(LOOPBACK, range, PortProtocol::Udp)
            .is_err()
    );
}

#[test]
fn a_second_request_for_a_held_pair_is_refused_naming_protocol_and_port() {
    let registry = registry_with_busy(&[]);
    let _held = registry.claim(LOOPBACK, PortProtocol::Tcp, 4_001).unwrap();
    let error = registry
        .claim(LOOPBACK, PortProtocol::Tcp, 4_001)
        .unwrap_err();
    assert_eq!(
        error,
        PortError::Held {
            protocol: PortProtocol::Tcp,
            port: 4_001
        }
    );
    assert_eq!(
        error.to_string(),
        "TCP port 4001 is already held by another listener of this node"
    );
}

#[test]
fn a_held_udp_pair_is_refused_naming_udp() {
    let registry = registry_with_busy(&[]);
    let _held = registry.claim(LOOPBACK, PortProtocol::Udp, 4_001).unwrap();
    let error = registry
        .claim(LOOPBACK, PortProtocol::Udp, 4_001)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "UDP port 4001 is already held by another listener of this node"
    );
}

#[test]
fn the_other_protocol_and_another_port_are_still_free() {
    let registry = registry_with_busy(&[]);
    let _tcp = registry.claim(LOOPBACK, PortProtocol::Tcp, 4_001).unwrap();
    assert_claimable(&registry, PortProtocol::Udp, 4_001);
    assert_claimable(&registry, PortProtocol::Tcp, 4_002);
}

#[test]
fn a_port_that_another_process_holds_is_refused_naming_protocol_and_port() {
    let registry = registry_with_busy(&[(PortProtocol::Tcp, 4_001)]);
    let error = registry
        .claim(LOOPBACK, PortProtocol::Tcp, 4_001)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "TCP port 4001 is in use by another process"
    );
    // The same number on the other protocol is a pair of its own.
    assert_claimable(&registry, PortProtocol::Udp, 4_001);
}

#[test]
fn a_refused_claim_holds_nothing() {
    let probe = Busy::default();
    probe.0.lock().unwrap().insert((PortProtocol::Tcp, 4_001));
    let registry = PortRegistry::with_probe(Arc::new(probe.clone()));
    assert!(registry.claim(LOOPBACK, PortProtocol::Tcp, 4_001).is_err());
    // The other process lets go: the refused pair never entered the set.
    probe.0.lock().unwrap().clear();
    assert_claimable(&registry, PortProtocol::Tcp, 4_001);
}

#[test]
fn dropping_a_lease_returns_its_pair_for_reuse() {
    let registry = registry_with_busy(&[]);
    let lease = registry.claim(LOOPBACK, PortProtocol::Udp, 4_001).unwrap();
    assert!(registry.claim(LOOPBACK, PortProtocol::Udp, 4_001).is_err());
    drop(lease);
    assert_claimable(&registry, PortProtocol::Udp, 4_001);
}

#[test]
fn releasing_one_pair_leaves_the_other_pairs_held() {
    let registry = registry_with_busy(&[]);
    let tcp = registry.claim(LOOPBACK, PortProtocol::Tcp, 4_001).unwrap();
    let _udp = registry.claim(LOOPBACK, PortProtocol::Udp, 4_001).unwrap();
    drop(tcp);
    assert_claimable(&registry, PortProtocol::Tcp, 4_001);
    assert!(registry.claim(LOOPBACK, PortProtocol::Udp, 4_001).is_err());
}

#[test]
fn a_released_port_of_the_range_is_allocated_again() {
    let registry = registry_with_busy(&[]);
    let range = range(2_000, 2_000);
    let lease = registry
        .allocate(LOOPBACK, range, PortProtocol::Udp)
        .unwrap();
    assert!(
        registry
            .allocate(LOOPBACK, range, PortProtocol::Udp)
            .is_err()
    );
    drop(lease);
    let again = registry
        .allocate(LOOPBACK, range, PortProtocol::Udp)
        .unwrap();
    assert_eq!(again.port(), 2_000);
}

#[test]
fn the_clones_of_a_registry_share_its_pairs() {
    let registry = registry_with_busy(&[]);
    let clone = registry.clone();
    let _held = registry.claim(LOOPBACK, PortProtocol::Tcp, 4_001).unwrap();
    assert!(clone.claim(LOOPBACK, PortProtocol::Tcp, 4_001).is_err());
}

#[test]
fn the_registry_of_the_process_is_one_registry_for_every_instance() {
    let first = PortRegistry::process();
    let second = PortRegistry::process();
    let lease = first
        .allocate(LOOPBACK, range(2_000, 65_535), PortProtocol::Tcp)
        .unwrap();
    assert_eq!(
        second
            .claim(LOOPBACK, PortProtocol::Tcp, lease.port())
            .unwrap_err(),
        PortError::Held {
            protocol: PortProtocol::Tcp,
            port: lease.port()
        }
    );
}

#[test]
fn the_scan_starts_inside_the_range_and_differs_between_processes() {
    assert_eq!(scan_start(7, 1), 0);
    let starts: HashSet<usize> = (1_000..1_016).map(|id| scan_start(id, 830)).collect();
    assert!(starts.iter().all(|start| *start < 830));
    assert_eq!(starts.len(), 16, "{starts:?}");
}

#[test]
fn the_scan_start_of_a_process_is_pinned() {
    // Known answers: the start must not drift with a change of the spread.
    assert_eq!(scan_start(1, 830), 319);
    assert_eq!(scan_start(4_242, 830), 371);
}

#[test]
fn the_probe_of_the_operating_system_sees_a_bound_tcp_port() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(OsProbe.in_use(LOOPBACK, PortProtocol::Tcp, port));
    drop(listener);
    assert!(!OsProbe.in_use(LOOPBACK, PortProtocol::Tcp, port));
}

#[test]
fn the_probe_of_the_operating_system_sees_a_bound_udp_port() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    assert!(OsProbe.in_use(LOOPBACK, PortProtocol::Udp, port));
    drop(socket);
    assert!(!OsProbe.in_use(LOOPBACK, PortProtocol::Udp, port));
}

#[test]
fn a_registry_over_the_operating_system_refuses_a_port_that_a_socket_holds() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let error = PortRegistry::new()
        .claim(LOOPBACK, PortProtocol::Tcp, port)
        .unwrap_err();
    assert_eq!(
        error,
        PortError::InUse {
            protocol: PortProtocol::Tcp,
            port
        }
    );
}

#[test]
fn the_debug_text_of_a_registry_lists_the_pairs_it_holds() {
    let registry = registry_with_busy(&[]);
    let _lease = registry.claim(LOOPBACK, PortProtocol::Tcp, 2_345).unwrap();

    let text = format!("{registry:?}");

    assert!(text.contains("PortRegistry"), "{text}");
    assert!(text.contains("Tcp"), "{text}");
    assert!(text.contains("2345"), "{text}");
}
