// SPDX-License-Identifier: AGPL-3.0-only
//! The issue paths of the challenge book count a challenge under the source prefix of the
//! connection that carried the request (ADR 0021 section 2.0, "Challenge limits"; ADR 0018
//! section 5), one test per purpose: the mailbox read challenge, the intro read challenge, the
//! intro ticket and the linking close challenge. A request with no IP source counts under one
//! shared key and is never exempt. Redemption stays bound to the authenticated peer.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_node::{
    challenge::Asker,
    connection_gate::{SourceKeys, SourcePrefix},
    linking::{LinkingLimits, LinkingMode, PublishRate},
};

use crate::{
    common::{
        intro_node::IntroNode,
        linking::{NoStoredAccounts, linking_service_with_book, queue_key as linking_queue_key},
    },
    intro_common::{Harness, MIB, default_rates, queue_key, requester, settings},
};

fn from(prefix: u32, peer: &PeerId) -> Asker {
    Asker {
        peer: *peer,
        source: Some(SourceKeys::single_level(SourcePrefix::V4(prefix))),
    }
}

fn sourceless(peer: &PeerId) -> Asker {
    Asker {
        peer: *peer,
        source: None,
    }
}

fn harness() -> Harness {
    Harness::new(default_rates(settings(64 * MIB, 4 * MIB)))
}

#[test]
fn an_intro_read_challenge_counts_under_the_source_prefix_of_the_connection() {
    let harness = harness();
    let queue = queue_key(1, 1);
    for _ in 0..3 {
        let peer = PeerId::random();
        let _ = harness
            .service
            .issue_read_challenge(&queue, &from(7, &peer));
    }
    let _ = harness
        .service
        .issue_read_challenge(&queue, &from(8, &PeerId::random()));

    let book = &harness.book;
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(7))),
        3
    );
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(8))),
        1
    );
}

#[test]
fn an_intro_read_challenge_with_no_ip_source_counts_under_the_shared_key() {
    let harness = harness();
    let queue = queue_key(1, 1);
    let _ = harness
        .service
        .issue_read_challenge(&queue, &sourceless(&PeerId::random()));
    let _ = harness
        .service
        .issue_read_challenge(&queue, &sourceless(&PeerId::random()));

    assert_eq!(harness.book.open_challenges_for_source(&None), 2);
}

#[test]
fn an_intro_ticket_counts_under_the_source_prefix_of_the_requester() {
    let harness = harness();
    harness.custodian(1, 1);

    let _ = harness.ticket(&requester(5), 1, 1);
    let _ = harness.ticket(&requester(5), 1, 1);
    let _ = harness.ticket(&requester(6), 1, 1);

    let book = &harness.book;
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(5))),
        2
    );
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(6))),
        1
    );
}

#[test]
fn a_linking_close_challenge_counts_under_the_source_prefix_of_the_connection() {
    let node = IntroNode::new(&[]);
    let (service, book) = linking_service_with_book(
        &node,
        LinkingMode::Public,
        Arc::new(NoStoredAccounts),
        LinkingLimits {
            publish_rate: PublishRate::new(60, 20).unwrap(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 512,
        },
    );
    let queue = linking_queue_key(&[3; 32]);

    for _ in 0..3 {
        let nonce = service.issue_close_challenge(&queue, &from(9, &PeerId::random()));
        assert!(nonce.is_some());
    }

    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(9))),
        3
    );
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(10))),
        0
    );
}
