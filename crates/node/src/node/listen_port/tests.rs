// SPDX-License-Identifier: AGPL-3.0-only
//! What a listen address becomes after its port went through the registry.

use std::{net::IpAddr, sync::Arc};

use libp2p::Multiaddr;

use super::reserve;
use crate::{
    config::PortRange,
    node::NodeError,
    port_registry::{PortError, PortProbe, PortProtocol, PortRegistry},
};

/// A host on which no process holds any port.
struct FreeHost;

impl PortProbe for FreeHost {
    fn in_use(&self, _ip: IpAddr, _protocol: PortProtocol, _port: u16) -> bool {
        false
    }
}

fn registry() -> PortRegistry {
    PortRegistry::with_probe(Arc::new(FreeHost))
}

fn range() -> PortRange {
    PortRange::new(2_000, 2_009).unwrap()
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

fn port_of(address: &Multiaddr) -> u16 {
    address
        .to_string()
        .split('/')
        .nth(4)
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn port_zero_becomes_a_port_of_the_range_with_the_rest_of_the_address_kept() {
    let registry = registry();
    let (tcp, lease) = reserve(&registry, range(), &address("/ip4/0.0.0.0/tcp/0")).unwrap();
    let lease = lease.unwrap();
    assert!((2_000..=2_009).contains(&lease.port()));
    assert_eq!(lease.protocol(), PortProtocol::Tcp);
    assert_eq!(tcp, address(&format!("/ip4/0.0.0.0/tcp/{}", lease.port())));
    let (quic, lease) = reserve(&registry, range(), &address("/ip6/::/udp/0/quic-v1")).unwrap();
    let lease = lease.unwrap();
    assert_eq!(lease.protocol(), PortProtocol::Udp);
    assert_eq!(
        quic,
        address(&format!("/ip6/::/udp/{}/quic-v1", lease.port()))
    );
    assert_ne!(port_of(&tcp), port_of(&quic));
}

#[test]
fn an_explicit_port_is_claimed_as_given_inside_or_outside_the_range() {
    let registry = registry();
    for (text, port) in [
        ("/ip4/127.0.0.1/tcp/4001", 4_001),
        ("/ip4/127.0.0.1/tcp/2005", 2_005),
    ] {
        let (listen, lease) = reserve(&registry, range(), &address(text)).unwrap();
        assert_eq!(listen, address(text));
        assert_eq!(lease.unwrap().port(), port);
    }
}

#[test]
fn a_second_listen_on_a_held_port_is_refused_naming_the_address_and_the_registry_error() {
    let registry = registry();
    let _first = reserve(&registry, range(), &address("/ip4/0.0.0.0/tcp/4001")).unwrap();
    let error = reserve(&registry, range(), &address("/ip4/127.0.0.1/tcp/4001")).unwrap_err();
    let NodeError::Port { addr, reason } = &error else {
        panic!("not a port refusal: {error}");
    };
    assert_eq!(addr, &address("/ip4/127.0.0.1/tcp/4001"));
    assert_eq!(
        *reason,
        PortError::Held {
            protocol: PortProtocol::Tcp,
            port: 4_001
        }
    );
}

#[test]
fn a_port_zero_request_with_no_free_port_in_the_range_is_refused() {
    let registry = registry();
    let one = PortRange::new(2_000, 2_000).unwrap();
    let _first = reserve(&registry, one, &address("/ip4/0.0.0.0/tcp/0")).unwrap();
    let error = reserve(&registry, one, &address("/ip4/0.0.0.0/tcp/0")).unwrap_err();
    assert!(matches!(
        error,
        NodeError::Port {
            reason: PortError::RangeExhausted { .. },
            ..
        }
    ));
}

#[test]
fn an_address_that_is_no_tcp_or_udp_endpoint_claims_nothing() {
    let registry = registry();
    for text in [
        "/memory/1",
        "/dns4/example.invalid/tcp/4001",
        "/ip4/0.0.0.0",
    ] {
        let (listen, lease) = reserve(&registry, range(), &address(text)).unwrap();
        assert_eq!(listen, address(text));
        assert!(lease.is_none(), "{text}");
    }
}
