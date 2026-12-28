// SPDX-License-Identifier: AGPL-3.0-only
//! The states of a node that is not reached, on the real wire: a refused connection, a listener
//! whose handshake fails, and another node at an address whose id is pinned (the `pigeon-node`
//! binary on the loopback address; two nodes started in turn on one port). The lookup, the dial
//! filter and the classification of each dial error have their case tables in `resolve::tests` of
//! this crate and the typed refusals of the first-use rule in `pigeon-sdk`
//! (`node_address::tests`); here they are wired once.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{io::Write as _, net::TcpListener};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_libp2p_client::Libp2pNodeProbe;
use pigeon_platform::error_chain::chain_text;
use pigeon_sdk::node_address::{ConnectFailure, NodeEndpoint, ReachError, reach_node};

use crate::support::node_process::{MAILBOX_FLAGS, NodeProcess};

/// The node id of the address a node reports.
fn id_of(address: &str) -> PeerId {
    let address: Multiaddr = address.parse().unwrap();
    address
        .iter()
        .find_map(|part| match part {
            Protocol::P2p(peer) => Some(peer),
            _ => None,
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_replaced_at_its_address_is_a_changed_node_id_and_is_not_used() {
    let port = NodeProcess::free_port();
    let first = NodeProcess::spawn_on_port(port, &MAILBOX_FLAGS);
    let first_id = id_of(&first.address());
    let typed = NodeEndpoint::parse(&format!("127.0.0.1:{port}")).unwrap();
    let pinned = reach_node(&Libp2pNodeProbe::default(), &typed, None)
        .await
        .unwrap();
    assert_eq!(pinned.known().peer_id(), &first_id);

    // The machine behind the address is replaced: another node, another id, the same address.
    let second = first.successor();
    let second_id = id_of(&second.address());
    assert_ne!(first_id, second_id);

    let error = reach_node(&Libp2pNodeProbe::default(), &typed, Some(first_id))
        .await
        .unwrap_err();
    let ReachError::DifferentNodeAnswered(different) = error else {
        panic!("the replaced node is a changed node id: {error:?}");
    };
    assert_eq!(different.pinned_short(), pinned.known().short_id());
    assert_ne!(different.pinned_short(), different.answered_short());
    // Nothing was stored: the node that is pinned is still the first one, and asking again
    // finds the same refusal.
    assert_eq!(pinned.known().peer_id(), &first_id);
    let again = reach_node(&Libp2pNodeProbe::default(), &typed, Some(first_id))
        .await
        .unwrap_err();
    assert!(
        matches!(again, ReachError::DifferentNodeAnswered(_)),
        "{again:?}"
    );

    // The connector path dials with the pinned id, and the node that answers proves another:
    // its own state, and no connection to use.
    let stale = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{first_id}");
    crate::support::type_node(&stale);
    let refused = crate::support::connect_own(&stale).await.err();
    assert_eq!(
        refused.as_ref().and_then(ConnectFailure::of),
        Some(ConnectFailure::NodeIdChanged),
        "{refused:?}"
    );
    let current = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{second_id}");
    crate::support::type_node(&current);
    crate::support::connect_own(&current).await.unwrap();
}

/// A listener on the loopback that answers every connection with text that is no handshake, and
/// its port. It ends with the process of the test.
fn no_node_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            let _ = connection
                .unwrap()
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_handshake_names_its_kind_and_no_address_to_the_probe_and_to_the_connector() {
    let port = no_node_listener();
    let typed = NodeEndpoint::parse(&format!("localhost:{port}")).unwrap();
    let written = format!("/dns/localhost/tcp/{port}/p2p/{}", PeerId::random());
    crate::support::type_node(&written);

    let probe = reach_node(&Libp2pNodeProbe::default(), &typed, None)
        .await
        .unwrap_err();
    let connector = crate::support::connect_own(&written).await.err().unwrap();

    assert!(matches!(probe, ReachError::Transport(_)), "{probe:?}");
    let errors: [&(dyn std::error::Error + 'static); 2] = [&probe, &connector];
    for error in errors {
        // `chain_text` is what the command line prints and logs.
        assert_eq!(
            chain_text(error),
            "cannot connect to the node: the handshake with the node failed"
        );
        let debug = format!("{error:?}");
        assert!(
            !debug.contains("127.0.0.1")
                && !debug.contains("localhost")
                && !debug.contains(&port.to_string()),
            "{debug}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_port_nobody_listens_on_is_a_refused_connection_whatever_the_name_gives() {
    let port = NodeProcess::free_port();
    for host in ["127.0.0.1", "localhost"] {
        let typed = NodeEndpoint::parse(&format!("{host}:{port}")).unwrap();
        let error = reach_node(&Libp2pNodeProbe::default(), &typed, None)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            ReachError::Connect(ConnectFailure::ConnectionRefused),
            "{host}"
        );
    }
}
