// SPDX-License-Identifier: AGPL-3.0-only
//! A node typed as a name and a port, on the real wire: the id of the node is learned from the
//! authenticated handshake of the first connection, kept in the stored address, and a different
//! node at the same endpoint is refused until the id is accepted. The nodes are the real
//! `pigeon-node` binary on the loopback address; no part of the handshake is replaced. The case
//! tables of the grammar and of the destination rule are in `pigeon-sdk`
//! (`node_address::tests`), and those of the lookup in `resolve::tests` of this crate.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::TcpListener;

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_libp2p_client::Libp2pNodeProbe;
use pigeon_sdk::{
    error::TransportError,
    node_address::{
        DestinationRefused, KnownNode, NodeEndpoint, ReachError, SHORT_ID_CHARACTERS, reach_node,
    },
};

use crate::support::node_process::NodeProcess;

/// The loopback port and the node id of the address a node reports.
fn port_and_id(address: &str) -> (u16, PeerId) {
    let address: Multiaddr = address.parse().unwrap();
    let (mut port, mut id) = (None, None);
    for part in &address {
        match part {
            Protocol::Tcp(tcp) => port = Some(tcp),
            Protocol::P2p(peer) => id = Some(peer),
            _ => {}
        }
    }
    (port.unwrap(), id.unwrap())
}

fn endpoint(text: &str) -> NodeEndpoint {
    NodeEndpoint::parse(text).unwrap()
}

/// The error of a connection that was refused before or at its dial.
fn connect_cause(error: ReachError) -> TransportError {
    match error {
        ReachError::Transport(error @ TransportError::Connect(_)) => error,
        other => panic!("a failed connection is a connect failure: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_id_of_a_node_typed_as_an_address_and_port_is_learned_on_the_first_connection() {
    let node = NodeProcess::spawn();
    let reported = node.address();
    let (port, id) = port_and_id(&reported);

    let reached = reach_node(
        &Libp2pNodeProbe::default(),
        &endpoint(&format!("127.0.0.1:{port}")),
        None,
    )
    .await
    .unwrap();

    assert!(reached.first_use());
    assert_eq!(reached.known().peer_id(), &id);
    assert_eq!(reached.known().address(), reported);
    assert_eq!(reached.peering_address(), reported);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_id_of_a_node_typed_as_a_name_and_port_is_learned_and_stored_with_the_name() {
    let node = NodeProcess::spawn();
    let (port, id) = port_and_id(&node.address());

    let reached = reach_node(
        &Libp2pNodeProbe::default(),
        &endpoint(&format!("localhost:{port}")),
        None,
    )
    .await
    .unwrap();

    assert!(reached.first_use());
    assert_eq!(
        reached.known().address(),
        format!("/dns/localhost/tcp/{port}/p2p/{id}")
    );
    assert!(id.to_string().ends_with(&reached.known().short_id()));
    // The address a node can dial is the IP address that connected, never the name.
    let connected: Vec<Protocol<'_>> = reached.connected_address().iter().collect();
    assert!(
        matches!(connected.as_slice(), [Protocol::Ip4(_) | Protocol::Ip6(_), Protocol::Tcp(tcp)] if *tcp == port),
        "{connected:?}"
    );
    assert!(
        reached
            .peering_address()
            .ends_with(&format!("/tcp/{port}/p2p/{id}")),
        "{}",
        reached.peering_address()
    );
    assert!(!reached.peering_address().contains("/dns"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kept_id_connects_again_through_the_stored_name_and_is_no_first_use() {
    let node = NodeProcess::spawn();
    let (port, id) = port_and_id(&node.address());
    let first = reach_node(
        &Libp2pNodeProbe::default(),
        &endpoint(&format!("localhost:{port}")),
        None,
    )
    .await
    .unwrap();
    let stored = first.known().address();

    let kept = KnownNode::parse(&stored).unwrap();
    let again = reach_node(
        &Libp2pNodeProbe::default(),
        kept.endpoint(),
        Some(*kept.peer_id()),
    )
    .await
    .unwrap();
    // The stored address, a name, is dialled by the adapter that every connection uses.
    crate::support::type_node(&stored);
    let connection = crate::support::connect_own(&stored).await.unwrap();

    assert!(!again.first_use());
    assert_eq!(again.known(), &kept);
    assert_eq!(connection.node_peer_id(), id.to_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_different_node_at_the_same_endpoint_is_refused_until_its_id_is_accepted() {
    let (first, second) = (NodeProcess::spawn(), NodeProcess::spawn());
    let (first_port, first_id) = port_and_id(&first.address());
    let (second_port, second_id) = port_and_id(&second.address());
    assert_ne!(first_id, second_id);
    // The first node is learned, as a person would: its id is pinned from that first connection.
    // The same name now answers with the port of the second node.
    let pinned = reach_node(
        &Libp2pNodeProbe::default(),
        &endpoint(&format!("localhost:{first_port}")),
        None,
    )
    .await
    .unwrap();
    let typed = endpoint(&format!("localhost:{second_port}"));

    let error = reach_node(
        &Libp2pNodeProbe::default(),
        &typed,
        Some(*pinned.known().peer_id()),
    )
    .await
    .unwrap_err();

    assert_eq!(error.to_string(), "a different node answered");
    let ReachError::DifferentNodeAnswered(different) = error else {
        panic!("a different id is a refusal");
    };
    assert_eq!(different.pinned_short(), pinned.known().short_id());
    let second_text = second_id.to_string();
    assert_eq!(
        different.answered_short(),
        second_text[second_text.len() - SHORT_ID_CHARACTERS..]
    );
    // Nothing was stored: the old address still refuses the new node at the connection itself.
    let stale = format!("/ip4/127.0.0.1/tcp/{second_port}/p2p/{first_id}");
    crate::support::type_node(&stale);
    let refused = crate::support::connect_own(&stale).await.err();
    assert!(
        matches!(refused, Some(TransportError::Connect(_))),
        "{refused:?}"
    );

    let accepted = different.accept_new_id();

    assert_eq!(accepted.peer_id(), &second_id);
    let again = reach_node(
        &Libp2pNodeProbe::default(),
        &typed,
        Some(*accepted.peer_id()),
    )
    .await
    .unwrap();
    assert!(!again.first_use());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_resolves_to_the_unspecified_address_is_refused_before_any_dial() {
    // A listener that would accept a dial to the unspecified address: it must see none.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    for typed in [format!("0.0.0.0:{port}"), format!("0:{port}")] {
        let error = reach_node(&Libp2pNodeProbe::default(), &endpoint(&typed), None)
            .await
            .unwrap_err();

        let TransportError::Connect(cause) = connect_cause(error) else {
            unreachable!("connect_cause returns a connect failure");
        };
        assert!(
            cause.inner().downcast_ref::<DestinationRefused>().is_some(),
            "{typed}: {cause:?}"
        );
    }
    assert!(
        listener.accept().is_err(),
        "a refused destination is never dialled"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_port_is_a_connect_failure_and_learns_no_id() {
    // Port 1 of the loopback address has no listener.
    let error = reach_node(&Libp2pNodeProbe::default(), &endpoint("127.0.0.1:1"), None)
        .await
        .unwrap_err();
    connect_cause(error);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_never_finishes_the_handshake_ends_in_an_error_and_not_in_a_hang() {
    // The kernel accepts the connection and nothing ever answers the handshake.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();

    let error = reach_node(
        &Libp2pNodeProbe::default(),
        &endpoint(&format!("127.0.0.1:{port}")),
        None,
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            error,
            ReachError::Transport(TransportError::TimedOut | TransportError::Connect(_))
        ),
        "{error:?}"
    );
}
