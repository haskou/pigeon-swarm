// SPDX-License-Identifier: AGPL-3.0-only
//! Two real nodes: the one that asks, and the one that was asked.

use pigeon_node::connection_gate::ConnectionPath;

use super::{HERE, THERE};
use crate::common::{
    proof_peer::{FAST_34, FAST_77},
    punch_node::{CIRCUIT_CLOSED, DIRECT_OPENED, DIRECT_PROVED, Look, PunchNode, Saw},
    routers::{Network, Router},
};

/// A node that asks behind `router`, and the one that it reached through the relay.
async fn meet(router: Router) -> (PunchNode, PunchNode) {
    let network = Network::default();
    let asks = PunchNode::start(&network, &FAST_34, HERE, router);
    let asked = PunchNode::start(&network, &FAST_77, THERE, Router::AtHome);
    asks.calls(asked.id);
    let proved = |look: &Look| look.count(Saw::Proved(ConnectionPath::Relayed)) == 1;
    assert!(proved(&asks.once(proved).await), "no way through the relay");
    (asks, asked)
}

#[tokio::test]
async fn two_nodes_behind_routers_end_with_one_direct_connection() {
    let (asks, asked) = meet(Router::AtHome).await;

    let looks = [
        (&asks, asks.once(Look::is_over).await, 0),
        (&asked, asked.once(Look::is_over).await, 1),
    ];

    for (node, look, incoming) in looks {
        node.assert_over(&look, true);
        assert_eq!(look.count(DIRECT_OPENED), 1, "{:?}", look.saw);
        assert_eq!(look.count(Saw::Closed(ConnectionPath::Direct)), 0);
        // A socket alone is no result: the peer proves itself on the new connection too.
        let at = |what: Saw| look.saw.iter().position(|saw| *saw == what);
        assert!(at(DIRECT_PROVED).is_some(), "{:?}", look.saw);
        assert!(at(DIRECT_PROVED) < at(CIRCUIT_CLOSED), "{:?}", look.saw);
        // The node that was asked did not choose this connection, so it counts against its
        // incoming ones.
        assert_eq!(look.incoming, incoming, "incoming connections");
    }
}

/// The router of one end shows another port to every target, so the dials never meet.
#[tokio::test]
async fn two_nodes_that_cannot_meet_try_three_times_and_end_without_a_connection() {
    let (asks, asked) = meet(Router::MovesThePort).await;

    for node in [&asks, &asked] {
        let look = node.once(|look| look.is_over() && look.clean).await;
        node.assert_over(&look, false);
        assert_eq!(look.count(DIRECT_OPENED), 0);
        assert!(look.clean, "something is left of the punch");
    }

    assert_eq!(asked.dialed(), vec![asks.address.clone(); 3]);
    let of_the_other = asks.dialed();
    assert!(of_the_other.len() <= 3, "{of_the_other:?}");
}

/// The relay ends a circuit when it wants, in the middle of a dial too.
#[tokio::test]
async fn a_node_that_goes_away_leaves_nothing_at_the_other() {
    for stays_asked in [true, false] {
        let (asks, asked) = meet(Router::MovesThePort).await;
        let (stays, goes) = if stays_asked {
            (asked, asks)
        } else {
            (asks, asked)
        };
        stays.dials(1).await;
        let dials = stays.dialed().len();
        drop(goes);

        let look = stays.once(|look| look.is_over() && look.clean).await;

        stays.assert_over(&look, false);
        assert!(look.clean, "asked: {stays_asked}");
        assert_eq!(stays.dialed().len(), dials, "a dial with no circuit");
    }
}
