// SPDX-License-Identifier: AGPL-3.0-only
//! The allowlist, one test per transport and per form of address.

use super::*;

/// The peer of the connection.
const PEER: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// Any other peer.
const OTHER: &str = "12D3KooWRwiPkkrH7V9ycCazhdbHNfuDiXaEHaSvCDnoKoyPRX6h";
/// A certificate hash, as WebRTC and WebTransport addresses carry one.
const CERTHASH: &str = "/certhash/uEiDDq4_xNyDorZBH3TlGazyJdOWSwvo4PUo5YHFMrvDE8g";

fn peer() -> PeerId {
    PEER.parse().unwrap()
}

/// The verdict on `address` for a connection of [`PEER`].
fn verdict(address: &str) -> Result<(), AddressRefusal> {
    check_tcp_address(&address.parse().unwrap(), Some(peer()))
}

#[track_caller]
fn assert_not_plain_tcp(address: &str) {
    assert_eq!(
        verdict(address),
        Err(AddressRefusal::NotPlainTcp),
        "{address}"
    );
}

#[test]
fn an_ip_address_with_a_tcp_port_is_accepted() {
    assert_eq!(verdict("/ip4/192.0.2.1/tcp/4001"), Ok(()));
    assert_eq!(verdict("/ip6/2001:db8::1/tcp/4001"), Ok(()));
    assert_eq!(verdict("/ip4/192.0.2.1/tcp/1"), Ok(()));
    assert_eq!(verdict("/ip4/192.0.2.1/tcp/65535"), Ok(()));
}

#[test]
fn a_tcp_address_that_names_the_expected_peer_is_accepted() {
    assert_eq!(
        verdict(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{PEER}")),
        Ok(())
    );
    assert_eq!(
        verdict(&format!("/ip6/2001:db8::1/tcp/4001/p2p/{PEER}")),
        Ok(())
    );
}

#[test]
fn a_tcp_address_that_names_another_peer_is_refused() {
    assert_eq!(
        verdict(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{OTHER}")),
        Err(AddressRefusal::UnexpectedPeer)
    );
}

#[test]
fn an_address_that_names_a_peer_is_refused_while_no_peer_is_known() {
    let address = format!("/ip4/192.0.2.1/tcp/4001/p2p/{PEER}")
        .parse()
        .unwrap();
    assert_eq!(
        check_tcp_address(&address, None),
        Err(AddressRefusal::UnexpectedPeer)
    );
}

#[test]
fn a_tcp_address_that_names_a_peer_twice_is_refused() {
    assert_not_plain_tcp(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{PEER}/p2p/{PEER}"));
}

#[test]
fn port_zero_is_refused() {
    assert_eq!(
        verdict("/ip4/192.0.2.1/tcp/0"),
        Err(AddressRefusal::PortZero)
    );
    assert_eq!(
        verdict(&format!("/ip6/2001:db8::1/tcp/0/p2p/{PEER}")),
        Err(AddressRefusal::PortZero)
    );
}

#[test]
fn an_empty_address_is_refused() {
    assert_eq!(
        check_tcp_address(&Multiaddr::empty(), Some(peer())),
        Err(AddressRefusal::Empty)
    );
}

#[test]
fn an_ip_address_without_a_port_is_refused() {
    assert_not_plain_tcp("/ip4/192.0.2.1");
    assert_not_plain_tcp(&format!("/ip4/192.0.2.1/p2p/{PEER}"));
}

#[test]
fn a_port_without_an_ip_address_is_refused() {
    assert_not_plain_tcp("/tcp/4001");
}

#[test]
fn a_peer_without_an_address_is_refused() {
    assert_not_plain_tcp(&format!("/p2p/{PEER}"));
}

#[test]
fn quic_is_refused() {
    assert_not_plain_tcp("/ip4/192.0.2.1/udp/4001/quic-v1");
    assert_not_plain_tcp(&format!("/ip6/2001:db8::1/udp/4001/quic-v1/p2p/{PEER}"));
    assert_not_plain_tcp("/ip4/192.0.2.1/udp/4001/quic");
    assert_not_plain_tcp("/ip4/192.0.2.1/udp/4001");
}

#[test]
fn a_relayed_address_is_refused_as_relayed_whatever_it_runs_over() {
    for relayed in [
        format!("/ip4/192.0.2.1/tcp/4001/p2p/{OTHER}/p2p-circuit"),
        format!("/ip4/192.0.2.1/tcp/4001/p2p/{OTHER}/p2p-circuit/p2p/{PEER}"),
        format!("/ip4/192.0.2.1/udp/4001/quic-v1/p2p/{OTHER}/p2p-circuit/p2p/{PEER}"),
        "/p2p-circuit/ip4/192.0.2.1/tcp/4001".to_owned(),
        "/p2p-circuit".to_owned(),
    ] {
        assert_eq!(verdict(&relayed), Err(AddressRefusal::Relayed), "{relayed}");
    }
}

#[test]
fn webrtc_is_refused() {
    assert_not_plain_tcp(&format!("/ip4/192.0.2.1/udp/4001/webrtc-direct{CERTHASH}"));
    assert_not_plain_tcp("/ip4/192.0.2.1/udp/4001/webrtc");
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/p2p-webrtc-direct");
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/p2p-webrtc-star");
}

#[test]
fn websocket_is_refused() {
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/ws");
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/wss");
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/tls/ws");
    assert_not_plain_tcp(&format!("/ip4/192.0.2.1/tcp/4001/ws/p2p/{PEER}"));
}

#[test]
fn webtransport_is_refused() {
    assert_not_plain_tcp(&format!(
        "/ip4/192.0.2.1/udp/4001/quic-v1/webtransport{CERTHASH}"
    ));
}

#[test]
fn a_named_security_protocol_after_the_port_is_refused() {
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/tls");
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/noise");
}

#[test]
fn any_other_component_after_the_port_is_refused() {
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/http");
    assert_not_plain_tcp("/ip4/192.0.2.1/tcp/4001/tcp/4002");
    assert_not_plain_tcp(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{PEER}/http"));
}

#[test]
fn a_component_before_the_ip_address_is_refused() {
    assert_not_plain_tcp("/dns4/node.example/ip4/192.0.2.1/tcp/4001");
    assert_not_plain_tcp("/ip6zone/eth0/ip6/fe80::1/tcp/4001");
    assert_not_plain_tcp("/ip4/192.0.2.9/ip4/192.0.2.1/tcp/4001");
}

#[test]
fn a_dns_name_is_refused() {
    for name in ["dns", "dns4", "dns6"] {
        assert_not_plain_tcp(&format!("/{name}/node.example/tcp/4001"));
    }
    assert_not_plain_tcp("/dnsaddr/node.example");
}

#[test]
fn an_address_inside_the_machine_is_refused() {
    assert_not_plain_tcp("/memory/4001");
    assert_not_plain_tcp("/unix/tmp%2Fnode.sock");
}

#[test]
fn an_unknown_or_malformed_address_is_no_address_value() {
    for text in [
        "ip4/192.0.2.1/tcp/4001",
        "/pigeon/1",
        "/ip4/192.0.2.1/tcp/65536",
    ] {
        assert!(text.parse::<Multiaddr>().is_err(), "{text}");
    }
    // The protocol code 0x3FFF is assigned to nothing, and the second address
    // ends inside its port.
    for bytes in [vec![0xFF, 0x7F], vec![4, 192, 0, 2, 1, 6, 0x0F]] {
        assert!(Multiaddr::try_from(bytes.clone()).is_err(), "{bytes:02x?}");
    }
}
