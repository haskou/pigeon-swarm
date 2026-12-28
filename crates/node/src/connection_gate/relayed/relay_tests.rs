// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of which relay an address names, and of the path of an open connection.

use libp2p::core::{Endpoint, transport::PortUse};

use super::*;

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

#[test]
fn the_relay_is_the_peer_right_before_the_only_circuit_part() {
    let [relay, other] = [PeerId::random(), PeerId::random()];
    let host = "/ip4/203.0.114.7/tcp/4001";
    for (text, expected) in [
        (format!("{host}/p2p/{relay}/p2p-circuit"), Some(relay)),
        (
            format!("{host}/p2p/{relay}/p2p-circuit/p2p/{other}"),
            Some(relay),
        ),
        (format!("{host}/p2p/{relay}"), None),
        (format!("{host}/p2p-circuit/p2p/{relay}"), None),
        ("/p2p-circuit".to_owned(), None),
        (
            format!("{host}/p2p/{relay}/p2p-circuit/p2p/{other}/p2p-circuit"),
            None,
        ),
    ] {
        assert_eq!(relay_of(&address(&text)), expected, "{text}");
    }
}

/// The other address of each end says nothing: a peer behind a relay may name any.
#[test]
fn the_path_of_an_open_connection_is_the_one_of_the_address_of_this_node_or_of_the_dial() {
    let direct = address("/ip4/203.0.114.7/tcp/4001");
    let relayed = address(&format!(
        "/ip4/203.0.114.7/tcp/4001/p2p/{}/p2p-circuit",
        PeerId::random()
    ));
    for (local, source, expected) in [
        (&direct, &relayed, ConnectionPath::Direct),
        (&relayed, &direct, ConnectionPath::Relayed),
    ] {
        let came_in = ConnectedPoint::Listener {
            local_addr: local.clone(),
            send_back_addr: source.clone(),
        };
        let dialed = ConnectedPoint::Dialer {
            address: local.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };
        assert_eq!(ConnectionPath::at(&came_in), expected);
        assert_eq!(ConnectionPath::at(&dialed), expected);
    }
}
