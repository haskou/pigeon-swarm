// SPDX-License-Identifier: AGPL-3.0-only
//! How long a handler keeps its connection.

use libp2p::{
    PeerId,
    swarm::{ConnectionId, NetworkBehaviour as _},
};

use super::*;

/// The limits of a relayed connection end one that waits. A direct one lives by what the
/// other behaviours do with it.
#[test]
fn a_handler_keeps_a_relayed_connection_and_no_direct_one() {
    let address = "/ip4/198.51.99.7/tcp/4001".parse().unwrap();
    for (path, keeps) in [
        (ConnectionPath::Relayed, true),
        (ConnectionPath::Direct, false),
    ] {
        let mut library = dcutr::Behaviour::new(PeerId::random());
        let library = library.handle_established_inbound_connection(
            ConnectionId::new_unchecked(1),
            PeerId::random(),
            &address,
            &address,
        );
        let handler = PunchHandler::new(library.unwrap(), path);
        assert_eq!(handler.connection_keep_alive(), keeps, "{path:?}");
    }
}
