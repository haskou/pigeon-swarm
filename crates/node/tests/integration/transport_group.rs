// SPDX-License-Identifier: AGPL-3.0-only
//! The key exchange group of the TLS handshake between Pigeon peers is X25519MLKEM768 and no
//! other (ADR 0004 section 6, ADR 0012 section 2.1).
//!
//! The first two tests read the two configuration functions that TCP and QUIC share: the groups,
//! and that no session is kept. The others read the group that the swarm of the node negotiates on
//! a live TCP connection, as listener and as dialer. The group of a QUIC connection cannot be
//! read: `libp2p-quic` exposes no session.

use libp2p::{
    Multiaddr, Swarm,
    futures::StreamExt as _,
    swarm::{SwarmEvent, dial_opts::DialOpts, dummy},
    tls,
};
use pigeon_node::node::NodeSwarm;
use tokio::sync::mpsc;

use crate::{
    common::{WAIT, test_keypair},
    negotiation_before_secure::start_node_swarm,
};

pub mod group_reader;

use group_reader::{HYBRID_GROUP, group_reading_peer};

/// The names of the groups of a TLS configuration, in the order it offers them.
macro_rules! group_names {
    ($config:expr) => {
        $config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect::<Vec<_>>()
    };
}

#[test]
fn each_tls_config_offers_x25519mlkem768_and_no_other_group() {
    let keypair = test_keypair();
    let client = tls::make_client_config(&keypair, None).unwrap();
    let server = tls::make_server_config(&keypair).unwrap();

    // Both are read before the first assertion, so a failure shows the two lists.
    let (client, server) = (group_names!(client), group_names!(server));
    assert_eq!(client, [HYBRID_GROUP], "client; the server has {server:?}");
    assert_eq!(server, [HYBRID_GROUP], "server; the client has {client:?}");
}

/// A ticket keeps the certificate chain of the peer, up to 64 KiB that the peer chose, in a store
/// that no memory bound of the node or of the client counts.
#[test]
fn no_tls_config_keeps_a_session_to_resume() {
    let keypair = test_keypair();
    let server = tls::make_server_config(&keypair).unwrap();
    let client = tls::make_client_config(&keypair, None).unwrap();

    // The second number is what a client may ask for in its hello.
    let tickets = (server.send_tls13_tickets, server.max_tls13_tickets);
    assert_eq!(tickets, (0, 0), "the server sends and stores tickets");
    let store = format!("{:?}", client.resumption);
    assert!(
        store.contains("NoClientSessionStorage"),
        "the client keeps tickets: {store}"
    );
}

/// Drives `node` and `peer` until the peer finished a handshake: the group, or why the dial of
/// one of them failed.
async fn negotiated_group(
    node: &mut NodeSwarm,
    peer: &mut Swarm<dummy::Behaviour>,
    groups: &mut mpsc::UnboundedReceiver<String>,
) -> String {
    let outcome = async {
        loop {
            tokio::select! {
                biased;
                Some(group) = groups.recv() => return group,
                event = node.select_next_some() => {
                    if let SwarmEvent::OutgoingConnectionError { error, .. } = event {
                        return format!("the dial of the node failed: {error}");
                    }
                }
                event = peer.select_next_some() => {
                    if let SwarmEvent::OutgoingConnectionError { error, .. } = event {
                        return format!("the dial of the peer failed: {error}");
                    }
                }
            }
        }
    };
    tokio::time::timeout(WAIT, outcome)
        .await
        .expect("no handshake and no failed dial")
}

#[tokio::test]
async fn a_tcp_handshake_with_the_node_negotiates_x25519mlkem768() {
    let (mut node, target) = start_node_swarm().await;
    let (mut peer, mut groups) = group_reading_peer();
    let address: Multiaddr = format!("/ip4/{}/tcp/{}", target.ip(), target.port())
        .parse()
        .unwrap();
    peer.dial(address).unwrap();

    let group = negotiated_group(&mut node, &mut peer, &mut groups).await;

    assert_eq!(group, HYBRID_GROUP);
}

#[tokio::test]
async fn a_tcp_handshake_that_the_node_dials_negotiates_x25519mlkem768() {
    let (mut node, _) = start_node_swarm().await;
    let (mut peer, mut groups) = group_reading_peer();
    peer.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = peer.select_next_some().await {
            break address;
        }
    };
    // A port of its own: a dial from the port the node listens on fails when another test of the
    // machine holds that port.
    node.dial(
        DialOpts::unknown_peer_id()
            .address(address)
            .allocate_new_port()
            .build(),
    )
    .unwrap();

    let group = negotiated_group(&mut node, &mut peer, &mut groups).await;

    assert_eq!(group, HYBRID_GROUP);
}
