// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the path of a connection: any address with a circuit in it is a relayed one.

use super::*;

const RELAY: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

#[test]
fn an_address_with_a_circuit_in_it_is_a_relayed_path_and_any_other_is_direct() {
    let through_a_relay = [
        format!("/ip4/203.0.114.7/tcp/4001/p2p/{RELAY}/p2p-circuit"),
        format!("/ip6/2a01:db8::7/udp/4001/quic-v1/p2p/{RELAY}/p2p-circuit/p2p/{RELAY}"),
        "/p2p-circuit".to_owned(),
    ];
    let direct = [
        "/ip4/203.0.114.7/tcp/4001".to_owned(),
        format!("/ip4/203.0.114.7/udp/4001/quic-v1/p2p/{RELAY}"),
    ];

    for (addresses, expected) in [
        (&through_a_relay[..], ConnectionPath::Relayed),
        (&direct[..], ConnectionPath::Direct),
    ] {
        for address in addresses {
            let parsed: Multiaddr = address.parse().unwrap();
            assert_eq!(ConnectionPath::inbound(&parsed), expected, "{address}");
            assert_eq!(ConnectionPath::outbound(&parsed), expected, "{address}");
        }
    }
}
