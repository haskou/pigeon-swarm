// SPDX-License-Identifier: AGPL-3.0-only
//! A hostile node that asks another for a direct connection. The node that was asked opens
//! the exchange, dials what the peer names and counts the connection as an incoming one.

use libp2p::{
    core::Endpoint,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
};
use pigeon_node::connection_gate::ConnectionPath;

use super::{HERE, NOBODY, THERE, dials_or_closes, parsed, refused_lists};
use crate::common::{
    proof_peer::{FAST_34, FAST_77, FAST_153},
    punch_by_hand::{ByHand, DCUTR, End},
    punch_node::{DIRECT_OPENED, Look, PunchNode, Saw},
    raw_streams::is_refused,
    routers::{Network, Router},
};

/// A peer by hand that reached a node through the relay.
struct Meeting {
    node: PunchNode,
    peer: ByHand,
    end: End,
}

impl Meeting {
    async fn new() -> Self {
        let network = Network::default();
        let node = PunchNode::start(&network, &FAST_77, THERE, Router::AtHome);
        Self::at(&network, node).await
    }

    async fn at(network: &Network, node: PunchNode) -> Self {
        let peer = ByHand::joins(network, &FAST_34, HERE, Router::AtHome);
        let end = peer.calls(node.id).await;
        Self { node, peer, end }
    }

    async fn assert_over_without_connection(&self) {
        let look = self.node.once(|look| look.is_over() && look.clean).await;
        self.node.assert_over(&look, false);
        assert!(look.clean, "something is left of the punch");
    }
}

#[tokio::test]
async fn a_node_dials_nothing_when_one_address_of_the_answer_is_refused() {
    for (wrong, addresses) in refused_lists("/ip4/198.51.99.99/tcp/9100") {
        let mut meeting = Meeting::new().await;
        let named = meeting.end.answers_punch(&addresses).await;
        let own = parsed(&[&format!("{THERE}/p2p/{}", FAST_77.peer_id())]);
        assert_eq!(named, Some(own), "it names its outer address");
        dials_or_closes(&meeting.node, &mut meeting.end).await;

        assert_eq!(meeting.node.dialed(), [], "{wrong}");
        meeting.assert_over_without_connection().await;
    }
}

#[tokio::test]
async fn a_later_answer_names_only_addresses_of_the_first() {
    let mut meeting = Meeting::new().await;
    let first = meeting.end.answers_punch(&parsed(&NOBODY[..1])).await;
    assert!(first.is_some());
    let second = meeting.end.answers_punch(&parsed(&NOBODY[..2])).await;
    assert!(second.is_some(), "a failed dial leaves two more tries");

    meeting.assert_over_without_connection().await;
    assert_eq!(meeting.node.dialed(), parsed(&NOBODY[..1]));
}

#[tokio::test]
async fn a_direct_connection_whose_peer_proves_nothing_is_closed_and_no_result() {
    let mut meeting = Meeting::new().await;
    let there = meeting.node.address.clone();
    let named = parsed(&[HERE]);
    let (_, silent) = tokio::join!(
        meeting.end.answers_punch(&named),
        meeting.peer.dials(&there, Endpoint::Dialer)
    );
    let silent = silent.expect("the dials did not meet");

    let open = meeting.node.once(|look| look.count(DIRECT_OPENED) == 1);
    let look = open.await;
    assert_eq!(look.incoming, 1, "it counts as an incoming connection");
    assert_eq!(look.results(), [false; 0], "a socket is no result");

    meeting.assert_over_without_connection().await;
    let look = meeting.node.look();
    let closed = Saw::Closed(ConnectionPath::Direct);
    assert_eq!(look.count(closed), 1, "{:?}", look.saw);
    drop(silent);
}

/// There was a place when the exchange began. Another took it before the dial.
#[tokio::test]
async fn a_node_whose_last_place_is_taken_meanwhile_does_not_dial() {
    let network = Network::default();
    let node = PunchNode::with_places(&network, &FAST_77, THERE, Router::Open, 1);
    let mut meeting = Meeting::at(&network, node).await;
    let mut stream = meeting.end.takes(DCUTR).await.expect("no exchange");
    let other = ByHand::joins(&network, &FAST_153, NOBODY[0], Router::Open);
    let other = other.dials(&meeting.node.address, Endpoint::Dialer).await;
    assert_eq!(
        meeting.node.once(|look| look.incoming == 1).await.incoming,
        1
    );

    let answered = meeting.end.answers_on(&mut stream, &parsed(&[HERE])).await;
    assert!(answered.is_some());
    dials_or_closes(&meeting.node, &mut meeting.end).await;

    assert_eq!(meeting.node.dialed(), []);
    let look = meeting.node.once(Look::is_over).await;
    meeting.node.assert_over(&look, false);
    drop(other);
}

#[tokio::test]
async fn a_peer_that_does_not_speak_the_protocol_ends_the_relayed_connection() {
    let mut meeting = Meeting::new().await;
    // It says no to every stream until the connection ends.
    let _ = meeting.end.takes("/nothing").await;
    assert_eq!(meeting.node.dialed(), []);
    meeting.assert_over_without_connection().await;
}

#[tokio::test]
async fn an_answer_that_is_none_ends_the_relayed_connection() {
    let mut meeting = Meeting::new().await;
    let mut stream = meeting.end.takes(DCUTR).await.expect("no exchange");
    stream.write_all(&[3, 0xff, 0xff, 0xff]).await.unwrap();
    stream.flush().await.unwrap();
    let _ = stream.read_to_end(&mut Vec::new()).await;
    dials_or_closes(&meeting.node, &mut meeting.end).await;

    assert_eq!(meeting.node.dialed(), []);
    meeting.assert_over_without_connection().await;
}

#[tokio::test]
async fn a_node_that_was_asked_takes_no_exchange_from_the_one_that_asks() {
    let meeting = Meeting::new().await;
    let stream = meeting.end.client.open().await.unwrap();
    assert!(is_refused(stream, DCUTR).await.unwrap());
}
