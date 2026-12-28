// SPDX-License-Identifier: AGPL-3.0-only
//! The shares of a day, the day itself and the part of it that listed peers keep.

use std::{collections::HashSet, time::Duration};

use libp2p::PeerId;
use tokio::time::advance;

use super::{
    super::*,
    support::{
        BLOCK, DAY, LARGE, NODE, SHARE, Shelf, ask, direct, is_refused, limits, server, stranger,
        take, take_from,
    },
};
use crate::connection_gate::native_source;

const FULL_DAY: Duration = Duration::from_hours(24);
/// The time in which a share gains one block, in nanoseconds: 24 hours / 2 048.
const SHARE_GAINS_A_BLOCK: u64 = 42_187_500_000;
/// The time in which the day of the network gains one block, in nanoseconds: 24 hours / 16 384.
const DAY_GAINS_A_BLOCK: u64 = 5_273_437_500;

#[tokio::test(start_paused = true)]
async fn a_peer_over_its_share_is_busy_at_a_block_border() {
    let server = server(Shelf::with(&[]), &[]);
    let peer = PeerId::random();
    // The least charge of a request is one block of 64 KiB, so the last range stops one block
    // before its end.
    assert_eq!(ask(&server, direct(peer, 1), NODE, LARGE).await, Ok(()));
    assert_eq!(take(&server, direct(peer, 1), SHARE).await, SHARE - 1);

    for host in [1, 2] {
        assert!(is_refused(&server, direct(peer, host)).await, "from {host}");
    }
    advance(Duration::from_nanos(SHARE_GAINS_A_BLOCK - 1)).await;
    assert!(is_refused(&server, direct(peer, 1)).await, "a moment early");
    advance(Duration::from_nanos(1)).await;
    assert_eq!(take(&server, direct(peer, 1), 2).await, 1);
    advance(FULL_DAY).await;
    assert_eq!(take(&server, direct(peer, 1), SHARE + 1).await, SHARE);
}

#[tokio::test(start_paused = true)]
async fn two_peers_of_one_prefix_share_it() {
    let one_address = [direct(PeerId::random(), 1), direct(PeerId::random(), 1)];
    // Two /56 of one /48, and then a /56 of another one.
    let native = |site, subnet| Requester::Direct {
        peer: PeerId::random(),
        source: native_source(0x2a00, 1, site, subnet),
    };
    let one_site = [native(1, 1), native(1, 2)];
    for (label, [first, second], elsewhere) in [
        ("one address", one_address, stranger(2)),
        ("one /48", one_site, native(2, 1)),
    ] {
        let server = server(Shelf::with(&[]), &[]);
        assert_eq!(take(&server, first, SHARE / 2).await, SHARE / 2, "{label}");
        assert_eq!(take(&server, second, SHARE).await, SHARE / 2, "{label}");
        assert!(is_refused(&server, first).await, "{label}: the first one");
        assert_eq!(take(&server, elsewhere, 1).await, 1, "{label}: elsewhere");
    }
}

/// What a full prefix refuses is not taken from the share of the peer.
#[tokio::test(start_paused = true)]
async fn a_refused_request_costs_the_peer_nothing() {
    let server = server(Shelf::with(&[]), &[]);
    assert_eq!(take(&server, stranger(1), SHARE + 1).await, SHARE);
    let peer = PeerId::random();
    for _ in 0..100 {
        assert!(is_refused(&server, direct(peer, 1)).await);
    }
    assert_eq!(take(&server, direct(peer, 2), SHARE + 1).await, SHARE);
}

#[tokio::test(start_paused = true)]
async fn a_forwarded_request_is_charged_to_the_requester_and_the_forwarded_share() {
    let server = server(Shelf::with(&[]), &[]);
    let [first, second, third] = [(); 3].map(|()| PeerId::random());
    let forwarded = |peer| Requester::Forwarded { peer };
    assert_eq!(take(&server, forwarded(first), SHARE / 2).await, SHARE / 2);
    assert_eq!(take(&server, forwarded(second), SHARE).await, SHARE / 2);
    assert!(is_refused(&server, forwarded(third)).await, "a third peer");

    // The first one paid half of its share, wherever it asks from.
    assert_eq!(take(&server, direct(first, 1), SHARE).await, SHARE / 2);
    // The forwarder paid nothing, as a peer and as a source.
    assert_eq!(take(&server, stranger(2), SHARE + 1).await, SHARE);
}

#[tokio::test(start_paused = true)]
async fn the_day_of_the_instance_ends_at_the_byte() {
    const BYTE_AFTER_THE_DAY: u8 = 2;
    const ONE_BYTE_SHORT: u8 = 3;
    const ENDS_WITH_A_BYTE: u8 = 4;
    let objects = [
        (BYTE_AFTER_THE_DAY, DAY * BLOCK + 1),
        (ONE_BYTE_SHORT, BLOCK - 1),
        (ENDS_WITH_A_BYTE, (DAY - 1) * BLOCK + 1),
    ];
    let peer = PeerId::random();
    let listed = (direct(peer, 1), NODE);

    // 65 535 bytes, 16 383 whole blocks and one byte: exactly the day.
    let exact = server(Shelf::with(&objects), &[peer]);
    let short = take_from(&exact, listed, ONE_BYTE_SHORT, (0, 1)).await;
    let rest = take_from(&exact, listed, ENDS_WITH_A_BYTE, (0, DAY)).await;
    assert_eq!((short, rest), (1, DAY));
    assert!(is_refused(&exact, listed.0).await, "after the last byte");

    // 16 384 whole blocks, and then one byte more. The first request is one block, so the byte
    // is the last block of a range that began while there was room.
    let over = server(Shelf::with(&objects), &[peer]);
    let first = take_from(&over, listed, BYTE_AFTER_THE_DAY, (0, 1)).await;
    let rest = take_from(&over, listed, BYTE_AFTER_THE_DAY, (1, DAY)).await;
    assert_eq!((first, rest), (1, DAY - 1), "one byte over the day");

    advance(Duration::from_nanos(DAY_GAINS_A_BLOCK - 1)).await;
    assert!(is_refused(&over, listed.0).await, "a moment early");
    advance(Duration::from_nanos(1)).await;
    assert_eq!(take(&over, listed.0, 2).await, 1);
    advance(FULL_DAY).await;
    assert_eq!(take(&over, listed.0, DAY + 1).await, DAY);
}

#[tokio::test(start_paused = true)]
async fn strangers_stop_at_an_eighth_and_a_listed_peer_goes_on() {
    let peer = PeerId::random();
    let listed = direct(peer, 1);
    let kept = server(Shelf::with(&[]), &[peer]);
    // More than a share, and one block, so that the last stranger stops inside a range.
    assert_eq!(take(&kept, listed, 2 * SHARE + 1).await, 2 * SHARE + 1);
    for host in 2..=5 {
        assert_eq!(take(&kept, stranger(host), SHARE).await, SHARE, "{host}");
    }
    assert_eq!(take(&kept, stranger(6), SHARE).await, SHARE - 1);
    assert!(is_refused(&kept, stranger(7)).await, "an eighth is kept");
    for class in [None, Some(ConnectionClass::Client)] {
        let without_a_proof = ask(&kept, listed, class, LARGE).await;
        assert_eq!(without_a_proof, Err(Refusal::Busy), "{class:?}");
    }
    assert_eq!(take(&kept, listed, SHARE + 1).await, SHARE, "the kept part");

    // Without a listed peer nothing is kept.
    let open = server(Shelf::with(&[]), &[]);
    for host in 1..=8 {
        assert_eq!(take(&open, stranger(host), SHARE).await, SHARE, "{host}");
    }
    assert!(is_refused(&open, stranger(9)).await, "the end of the day");
}

/// Its connections have no class: the key and the list of the network stand for it.
#[tokio::test(start_paused = true)]
async fn a_private_network_knows_its_listed_peers_without_a_class() {
    let peer = PeerId::random();
    let listed = ListedPeers::Private(HashSet::from([peer]));
    let server = ObjectServer::new(Shelf::with(&[]), limits(), listed, ReadPlaces::new(16));
    let blocks = (0, SHARE + 1);
    let of_the_list = take_from(&server, (direct(peer, 1), None), LARGE, blocks).await;
    let of_a_stranger = take_from(&server, (stranger(2), None), LARGE, blocks).await;
    assert_eq!((of_the_list, of_a_stranger), (SHARE + 1, SHARE));
}
