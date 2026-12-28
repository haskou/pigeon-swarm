// SPDX-License-Identifier: AGPL-3.0-only
//! A hostile node that was asked for a direct connection: it opens the exchange, as often
//! as it likes, and names what the other end should dial.

use libp2p::{
    Multiaddr,
    core::Endpoint,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
};

use super::{HERE, NOBODY, THERE, dials_or_closes, parsed, refused_lists};
use crate::common::{
    log_watch,
    proof_peer::{FAST_34, FAST_77, FAST_153, negotiate},
    punch_by_hand::{ByHand, DCUTR, End},
    punch_node::{DIRECT_OPENED, Look, PunchNode, Saw},
    routers::{Network, Router},
};

/// A node that asks a peer by hand through the relay.
struct Meeting {
    network: Network,
    node: PunchNode,
    peer: ByHand,
    end: End,
}

impl Meeting {
    async fn new() -> Self {
        let network = Network::default();
        let node = PunchNode::start(&network, &FAST_34, HERE, Router::AtHome);
        let mut peer = ByHand::joins(&network, &FAST_77, THERE, Router::AtHome);
        node.calls(FAST_77.peer_id());
        let end = peer.takes_circuit().await;
        Self {
            network,
            node,
            peer,
            end,
        }
    }

    /// One exchange that names `addresses`, up to the end of the dials that it makes.
    async fn punches(&self, addresses: &[Multiaddr]) {
        let before = self.node.look().failed_dials;
        if self.end.asks_to_punch(addresses).await.is_ok() {
            let ended = |look: &Look| look.failed_dials > before || look.is_over();
            self.node.once(ended).await;
        }
    }

    async fn assert_over_without_connection(&self) {
        let look = self.node.once(|look| look.is_over() && look.clean).await;
        self.node.assert_over(&look, false);
        assert!(look.clean, "something is left of the punch");
    }
}

fn sorted(mut addresses: Vec<Multiaddr>) -> Vec<Multiaddr> {
    addresses.sort();
    addresses
}

#[tokio::test]
async fn a_node_names_its_outer_address_and_dials_the_four_that_a_peer_names() {
    let meeting = Meeting::new().await;

    let named = meeting.end.asks_to_punch(&parsed(&NOBODY)).await.unwrap();
    meeting.node.dials(4).await;

    let own = parsed(&[&format!("{HERE}/p2p/{}", FAST_34.peer_id())]);
    assert_eq!(named, own);
    assert_eq!(sorted(meeting.node.dialed()), sorted(parsed(&NOBODY)));
}

#[tokio::test]
async fn a_node_dials_nothing_when_one_address_of_a_peer_is_refused() {
    for (wrong, addresses) in refused_lists("/ip4/203.0.114.99/tcp/9100") {
        let mut meeting = Meeting::new().await;
        let _ = meeting.end.asks_to_punch(&addresses).await;
        dials_or_closes(&meeting.node, &mut meeting.end).await;

        assert_eq!(meeting.node.dialed(), [], "{wrong}");

        // It is over: the peer gets no second try with a better list.
        meeting.assert_over_without_connection().await;
        assert!(meeting.end.asks_to_punch(&parsed(&NOBODY)).await.is_err());
        assert_eq!(meeting.node.dialed(), [], "{wrong}, later");
    }
}

#[tokio::test]
async fn a_node_dials_three_times_for_one_relayed_connection() {
    let meeting = Meeting::new().await;
    for _ in 0..5 {
        meeting.punches(&parsed(&NOBODY[..1])).await;
    }
    assert_eq!(meeting.node.dialed(), parsed(&[NOBODY[0]; 3]));
    meeting.assert_over_without_connection().await;
}

#[tokio::test]
async fn a_later_try_names_only_addresses_of_the_first() {
    let meeting = Meeting::new().await;
    meeting.punches(&parsed(&NOBODY[..2])).await;
    meeting.punches(&parsed(&NOBODY[1..2])).await;
    let dialed = [NOBODY[0], NOBODY[1], NOBODY[1]];
    assert_eq!(sorted(meeting.node.dialed()), parsed(&dialed), "fewer");

    let meeting = Meeting::new().await;
    meeting.punches(&parsed(&NOBODY[..1])).await;
    meeting.punches(&parsed(&NOBODY[..2])).await;
    assert_eq!(meeting.node.dialed(), parsed(&NOBODY[..1]), "one more");
    meeting.assert_over_without_connection().await;
}

/// Who answers at an address that a peer named is not always that peer.
#[tokio::test]
async fn a_dial_that_another_node_answers_is_a_failed_try() {
    let meeting = Meeting::new().await;
    let mut other = ByHand::joins(&meeting.network, &FAST_153, NOBODY[0], Router::Open);
    let there = parsed(&NOBODY[..1]);
    for _ in 0..3 {
        let answers = other.takes_as(&FAST_153, Endpoint::Listener);
        tokio::join!(meeting.punches(&there), answers);
    }

    let look = meeting.node.look();
    assert_eq!(look.count(DIRECT_OPENED), 0, "{:?}", look.saw);
    assert_eq!(meeting.node.dialed().len(), 3);
    meeting.assert_over_without_connection().await;
}

#[tokio::test]
async fn a_direct_connection_whose_peer_proves_nothing_is_closed_and_no_result() {
    let meeting = Meeting::new().await;
    let theirs = parsed(&[THERE]);
    let here = &meeting.node.address;
    let (_, silent) = tokio::join!(
        meeting.end.asks_to_punch(&theirs),
        meeting.peer.dials(here, Endpoint::Listener)
    );
    let silent = silent.expect("the dials did not meet");

    let open = meeting.node.once(|look| look.count(DIRECT_OPENED) == 1);
    assert_eq!(open.await.results(), [false; 0], "a socket is no result");

    meeting.assert_over_without_connection().await;
    let look = meeting.node.look();
    let closed = Saw::Closed(pigeon_node::connection_gate::ConnectionPath::Direct);
    assert_eq!(look.count(closed), 1, "{:?}", look.saw);
    drop(silent);
}

#[tokio::test]
async fn a_peer_that_opens_exchanges_without_a_pause_writes_no_line_to_the_log() {
    log_watch::install();
    let meeting = Meeting::new().await;
    let before = log_watch::output();
    let mut held = Vec::new();
    for _ in 0..20 {
        let Ok(stream) = meeting.end.client.open().await else {
            break;
        };
        held.extend(negotiate(stream, DCUTR).await);
    }
    meeting.node.once(Look::is_over).await;
    assert_eq!(log_watch::output(), before);
    meeting.assert_over_without_connection().await;
}

/// The peer keeps the first exchange open, so none of them fails or reaches a dial. The
/// library counts them in one byte and stops the node at the 256th.
#[tokio::test]
async fn hundreds_of_exchanges_at_once_end_the_relayed_connection_after_a_few() {
    let meeting = Meeting::new().await;
    let first = meeting.end.client.open().await.unwrap();
    let first = negotiate(first, DCUTR).await.unwrap();
    let mut taken = 0;
    for _ in 0..300 {
        let Ok(stream) = meeting.end.client.open().await else {
            break;
        };
        if negotiate(stream, DCUTR).await.is_err() {
            break;
        }
        taken += 1;
    }

    // The end takes a moment to arrive here.
    assert!(taken < 50, "the node took {taken} more exchanges");
    meeting.assert_over_without_connection().await;
    drop(first);
}

#[tokio::test]
async fn a_message_that_is_none_ends_the_relayed_connection() {
    let mut meeting = Meeting::new().await;
    let stream = meeting.end.client.open().await.unwrap();
    let mut stream = negotiate(stream, DCUTR).await.unwrap();
    stream.write_all(&[3, 0xff, 0xff, 0xff]).await.unwrap();
    stream.flush().await.unwrap();
    let _ = stream.read_to_end(&mut Vec::new()).await;
    dials_or_closes(&meeting.node, &mut meeting.end).await;

    assert_eq!(meeting.node.dialed(), []);
    meeting.assert_over_without_connection().await;
}
