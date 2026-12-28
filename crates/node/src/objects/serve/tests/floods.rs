// SPDX-License-Identifier: AGPL-3.0-only
//! What a peer that is over a limit costs the node: no lookup, no read, no byte of the day and no
//! line of the log.

use libp2p::PeerId;

use super::{
    super::*,
    support::{
        DAY, LARGE, NODE, SHARE, Shelf, UNKNOWN, ask, direct, is_refused, root, server, stranger,
        take,
    },
};
use crate::logging::{subscriber, test_support::Capture};

/// `count` answers for `requester` that are in progress together.
async fn answers(
    server: &ObjectServer,
    requester: Requester,
    count: usize,
) -> Vec<Result<ObjectAnswer, Refusal>> {
    let mut answers = Vec::new();
    for _ in 0..count {
        let request = BlockRequest::Manifest(root(LARGE));
        answers.push(server.provider(requester, NODE).admit(&request).await);
    }
    answers
}

/// Each stream has a provider of its own, as on several connections.
#[tokio::test(start_paused = true)]
async fn a_ninth_answer_of_a_peer_waits_for_the_end_of_another() {
    let peer = PeerId::random();
    for listed in [&[][..], &[peer]] {
        let shelf = Shelf::with(&[]);
        let server = server(shelf.clone(), listed);
        let mut held = answers(&server, direct(peer, 1), 8).await;
        assert!(held.iter().all(Result::is_ok), "eight answers");

        assert!(is_refused(&server, direct(peer, 2)).await, "a ninth one");
        assert_eq!(shelf.counts(), (8, 0), "a ninth one was looked up");
        assert_eq!(ask(&server, stranger(1), NODE, LARGE).await, Ok(()));

        held.pop();
        let again = answers(&server, direct(peer, 2), 2).await;
        let refused = again.iter().map(|answer| answer.as_ref().err());
        assert!(refused.eq([None, Some(&Refusal::Busy)]), "one place");
    }
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_unknown_roots_leaves_the_day_of_the_instance_whole() {
    let peer = PeerId::random();
    let shelf = Shelf::with(&[]);
    let server = server(shelf.clone(), &[peer]);
    for host in 2..=9 {
        let stranger = stranger(host);
        for _ in 0..SHARE {
            let answer = ask(&server, stranger, NODE, UNKNOWN).await;
            assert_eq!(answer, Err(Refusal::Unavailable));
        }
        let over = ask(&server, stranger, NODE, UNKNOWN).await;
        assert_eq!(over, Err(Refusal::Busy), "each request costs 64 KiB");
    }
    let flood = usize::try_from(8 * SHARE).unwrap();
    assert_eq!(shelf.counts(), (flood, 0));
    assert_eq!(take(&server, direct(peer, 1), DAY + 1).await, DAY);
}

#[tokio::test(start_paused = true)]
async fn over_a_limit_nothing_is_looked_up() {
    let listed = PeerId::random();
    let shelf = Shelf::with(&[]);
    let server = server(shelf.clone(), &[listed]);
    let [peer, forwarded] = [(); 2].map(|()| PeerId::random());

    // After each of these one more limit is reached.
    let spent = [
        ("the peer", direct(peer, 1), direct(peer, 2)),
        ("the prefix", stranger(3), stranger(3)),
        (
            "the forwarded paths",
            Requester::Forwarded { peer: forwarded },
            Requester::Forwarded {
                peer: PeerId::random(),
            },
        ),
        ("the kept eighth", direct(listed, 4), stranger(5)),
        ("the day", direct(listed, 4), direct(listed, 6)),
    ];
    for (limit, spends, asks) in spent {
        let wanted = if limit == "the kept eighth" {
            DAY - 4 * SHARE
        } else {
            SHARE
        };
        assert_eq!(take(&server, spends, wanted).await, wanted, "{limit}");
        let before = shelf.counts();
        assert!(is_refused(&server, asks).await, "{limit} is no limit");
        assert_eq!(shelf.counts(), before, "{limit}");
    }
    assert_eq!(shelf.counts().1, 0);
}

#[tokio::test(start_paused = true)]
async fn refusals_over_a_limit_write_one_line_with_their_count_and_no_name() {
    let server = server(Shelf::with(&[]), &[]);
    let peer = PeerId::random();
    let of_the_requests = Capture::default();
    let of_the_summary = Capture::default();

    // The test runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(of_the_requests.clone(), Some("info")));
    assert_eq!(take(&server, direct(peer, 1), SHARE).await, SHARE);
    for _ in 0..500 {
        assert!(is_refused(&server, direct(peer, 1)).await, "over its share");
    }
    drop(guard);
    tracing::subscriber::with_default(subscriber(of_the_summary.clone(), Some("info")), || {
        server.flush_summary();
        server.flush_summary();
    });

    assert_eq!(of_the_requests.text(), "", "a line for a request");
    let line = of_the_summary.text();
    assert_eq!(line.lines().count(), 1, "{line}");
    for part in ["blocks/1", "over_limit=500"] {
        assert!(line.contains(part), "no {part} in {line}");
    }
    assert!(!line.contains(&peer.to_string()), "{line}");
}
