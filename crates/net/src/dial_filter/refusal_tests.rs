// SPDX-License-Identifier: AGPL-3.0-only
//! What a refusal says: the reason for each kind of address, so a log line
//! shows why a dial was not made.

use libp2p::Multiaddr;

use super::{DialPolicy, DialRefused, check_dial};

fn refusal(text: &str) -> DialRefused {
    let address: Multiaddr = text.parse().unwrap();
    check_dial(&address, DialPolicy::Public).unwrap_err()
}

#[test]
fn a_range_refusal_names_the_range() {
    assert_eq!(
        refusal("/ip4/10.1.2.3/tcp/4001").to_string(),
        "address in RFC 1918 10.0.0.0/8"
    );
    assert_eq!(
        refusal("/ip6/2001:db8::1/tcp/4001").to_string(),
        "address in documentation 2001:db8::/32"
    );
}

#[test]
fn a_class_refusal_and_a_shape_refusal_say_which_they_are() {
    assert_eq!(
        refusal("/ip4/127.0.0.1/tcp/4001").to_string(),
        "an address that no other machine can reach"
    );
    assert_eq!(
        refusal("/dns4/example.org/tcp/4001").to_string(),
        "not an IP address with a port"
    );
}

/// The transports dial the last host and port of an address, and the filter judges the
/// first ones.
#[test]
fn an_address_with_a_second_host_or_port_is_refused() {
    for second in [
        "/ip4/127.0.0.1/tcp/22",
        "/ip4/9.9.9.9",
        "/ip6/::1",
        "/ip6zone/eth0",
        "/dns/example.org",
        "/dns4/example.org",
        "/dns6/example.org",
        "/dnsaddr/example.org",
        "/tcp/22",
        "/udp/22",
        "/sctp/22",
        "/dccp/22",
        "/quic-v1/ip4/127.0.0.1",
        "/p2p-circuit/ip4/127.0.0.1",
    ] {
        for first in ["/ip4/9.9.9.9/tcp/1", "/ip6/2a00:1450::7/udp/1"] {
            let address: Multiaddr = format!("{first}{second}").parse().unwrap();
            for policy in [DialPolicy::Public, DialPolicy::PublicPlusInternal] {
                let refused = check_dial(&address, policy);
                assert_eq!(refused, Err(DialRefused::SecondHostOrPort), "{address}");
            }
        }
    }
    assert_eq!(
        refusal("/ip4/9.9.9.9/tcp/1/tcp/22").to_string(),
        "a second host or port behind the first"
    );
}

#[test]
fn what_is_no_host_and_no_port_may_follow_the_port() {
    let peer = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
    for address in [
        "/ip4/9.9.9.9/udp/1/quic-v1".to_owned(),
        "/ip4/9.9.9.9/tcp/1/ws".to_owned(),
        format!("/ip4/9.9.9.9/tcp/1/p2p/{peer}"),
        format!("/ip4/9.9.9.9/tcp/1/p2p/{peer}/p2p-circuit/p2p/{peer}"),
    ] {
        let address: Multiaddr = address.parse().unwrap();
        assert_eq!(check_dial(&address, DialPolicy::Public), Ok(()));
    }
}
