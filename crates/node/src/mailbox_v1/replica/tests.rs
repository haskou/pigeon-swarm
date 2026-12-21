// SPDX-License-Identifier: AGPL-3.0-only
//! Replica treatment belongs to the authenticated `PeerId` of a connection of
//! the node class (ADR 0021 section 2.5; ADR 0034 section 2.5).

use libp2p::PeerId;

use super::*;

#[test]
fn only_a_configured_peer_gets_replica_treatment() {
    let (configured, stranger) = (PeerId::random(), PeerId::random());
    let peers = ReplicaPeers::from_configured([configured]);
    assert!(peers.grants(&configured, Some(ConnectionClass::Node)));
    assert!(!peers.grants(&stranger, Some(ConnectionClass::Node)));
    // The class is the node's privilege, not the peer's: the table of classes
    // is `holds_node_privileges`, this pins that the grant asks it.
    assert!(!peers.grants(&configured, Some(ConnectionClass::Client)));
}

#[test]
fn a_node_with_no_peers_grants_nobody() {
    assert!(!ReplicaPeers::default().grants(&PeerId::random(), Some(ConnectionClass::Node)));
}
