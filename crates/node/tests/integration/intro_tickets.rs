// SPDX-License-Identifier: AGPL-3.0-only
//! `ReserveIntro`, `PutIntro` and `ReadIntro` (ADR 0021 sections 2.7 and 2.11):
//! tickets only after the limiter, single-use tickets bound to the peer, the
//! answers of the refusals, and the read under the node's join.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::intro_common;

use intro_common::{
    BUCKET, GOOD_PROOF, Harness, MIB, default_rates, queue_key, requester, same_peer, settings,
};
use libp2p::PeerId;
use pigeon_node::intro::{PutOutcome, ReadOutcome, ReserveOutcome};
use pigeon_proto::mailbox_v1::IntroTicket;

fn harness() -> Harness {
    Harness::new(default_rates(settings(64 * MIB, 4 * MIB)))
}

#[test]
fn a_custodian_issues_a_ticket_that_one_put_spends() {
    let harness = harness();
    harness.custodian(1, 1);
    let who = requester(1);
    let ticket = harness.ticket(&who, 1, 1);
    assert_eq!(
        harness.put_with(&who, 1, 1, ticket, BUCKET),
        PutOutcome::Stored
    );
    assert_eq!(
        harness.put_with(&who, 1, 1, ticket, BUCKET),
        PutOutcome::Denied
    );
}

#[test]
fn every_reserve_refusal_is_denied_and_issues_no_ticket() {
    let harness = harness();
    let who = requester(1);
    // Unknown account or device, and not the custodian: nothing is registered.
    assert_eq!(harness.reserve(&who, 9, 1), ReserveOutcome::Denied);
    // A revoked key: the custodian entry is gone.
    harness.custodian(1, 1);
    harness.directory.remove(1, 1);
    assert_eq!(harness.reserve(&who, 1, 1), ReserveOutcome::Denied);
    assert_eq!(harness.book.open_challenges(), 0);
}

#[test]
fn the_limiter_refusal_is_denied_and_issues_no_ticket() {
    let harness = harness();
    harness.custodian(1, 1);
    let who = requester(1);
    for _ in 0..5 {
        harness.ticket(&who, 1, 1);
    }
    assert_eq!(harness.book.open_challenges(), 5);
    // The sixth is over the burst of 5: the same answer as any other refusal,
    // and the book holds no sixth ticket.
    assert_eq!(harness.reserve(&who, 1, 1), ReserveOutcome::Denied);
    assert_eq!(harness.book.open_challenges(), 5);
}

#[test]
fn the_limiter_keys_on_the_source_prefix_not_the_peer_id() {
    let harness = harness();
    harness.custodian(1, 1);
    for _ in 0..5 {
        harness.ticket(&requester(7), 1, 1);
    }
    // A new peer id from the same prefix gets no fresh burst.
    assert_eq!(harness.reserve(&requester(7), 1, 1), ReserveOutcome::Denied);
    // Another prefix does.
    assert!(matches!(
        harness.reserve(&requester(8), 1, 1),
        ReserveOutcome::Ticket(_)
    ));
}

#[test]
fn a_ticket_is_bound_to_the_peer_that_asked_for_it() {
    let harness = harness();
    harness.custodian(1, 1);
    let owner = requester(1);
    let ticket = harness.ticket(&owner, 1, 1);
    let thief = same_peer(1, PeerId::random());
    assert_eq!(
        harness.put_with(&thief, 1, 1, ticket, BUCKET),
        PutOutcome::Denied
    );
    // The thief did not spend it.
    assert_eq!(
        harness.put_with(&owner, 1, 1, ticket, BUCKET),
        PutOutcome::Stored
    );
}

#[test]
fn a_ticket_is_bound_to_its_queue() {
    let harness = harness();
    harness.custodian(1, 1);
    harness.custodian(1, 2);
    let who = requester(1);
    let ticket = harness.ticket(&who, 1, 1);
    assert_eq!(
        harness.put_with(&who, 1, 2, ticket, BUCKET),
        PutOutcome::Denied
    );
}

#[test]
fn a_ticket_expires_with_the_challenge_time_to_live() {
    let harness = harness();
    harness.custodian(1, 1);
    let who = requester(1);
    let ticket = harness.ticket(&who, 1, 1);
    harness.clock.advance(std::time::Duration::from_secs(31));
    assert_eq!(
        harness.put_with(&who, 1, 1, ticket, BUCKET),
        PutOutcome::Denied
    );
}

#[test]
fn a_made_up_ticket_is_denied() {
    let harness = harness();
    harness.custodian(1, 1);
    let ticket = IntroTicket::new([9; 32]);
    assert_eq!(
        harness.put_with(&requester(1), 1, 1, ticket, BUCKET),
        PutOutcome::Denied
    );
}

#[test]
fn a_blob_under_the_bucket_is_denied_and_keeps_the_ticket() {
    let harness = harness();
    harness.custodian(1, 1);
    let who = requester(1);
    let ticket = harness.ticket(&who, 1, 1);
    assert_eq!(
        harness.put_with(&who, 1, 1, ticket, 4 * 1024),
        PutOutcome::Denied
    );
    assert_eq!(
        harness.put_with(&who, 1, 1, ticket, BUCKET),
        PutOutcome::Stored
    );
}

#[test]
fn a_put_after_the_custody_ended_is_denied_and_spends_the_ticket() {
    let harness = harness();
    harness.custodian(1, 1);
    let who = requester(1);
    let ticket = harness.ticket(&who, 1, 1);
    harness.directory.remove(1, 1);
    assert_eq!(
        harness.put_with(&who, 1, 1, ticket, BUCKET),
        PutOutcome::Denied
    );
    assert_eq!(harness.book.open_challenges(), 0);
}

#[test]
fn a_full_queue_answers_quota_exceeded_not_denied() {
    let harness = harness();
    harness.custodian(1, 1);
    // The cap of 1 MiB: 64 blobs of 16 KiB, from prefixes of their own.
    for prefix in 0..64 {
        assert_eq!(
            harness.write(&requester(prefix), 1, 1, BUCKET),
            PutOutcome::Stored
        );
    }
    assert_eq!(
        harness.write(&requester(1000), 1, 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
}

#[test]
fn the_owner_reads_the_queue_after_a_proof_for_the_key_of_the_join() {
    let harness = harness();
    let key = harness.custodian(1, 1);
    assert_eq!(
        harness.write(&requester(1), 1, 1, BUCKET),
        PutOutcome::Stored
    );
    let reader = PeerId::random();
    let request = harness.read_request(&reader, 1, 1, GOOD_PROOF);
    let ReadOutcome::Blobs(blobs) = harness.service.read(&request, &reader).unwrap() else {
        panic!("the owner was denied");
    };
    assert_eq!(blobs.len(), 1);
    assert_eq!(blobs[0].bytes.len(), BUCKET);
    // The node asked the port about the key of its join, and only that one.
    assert_eq!(harness.verifier.asked(), vec![key]);
}

#[test]
fn a_read_with_a_proof_the_port_refuses_is_denied() {
    let harness = harness();
    harness.custodian(1, 1);
    assert_eq!(
        harness.write(&requester(1), 1, 1, BUCKET),
        PutOutcome::Stored
    );
    let reader = PeerId::random();
    let request = harness.read_request(&reader, 1, 1, [0x02; 64]);
    assert_eq!(
        harness.service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}

#[test]
fn a_read_for_a_revoked_or_unknown_device_is_denied_after_one_stand_in_verify() {
    let harness = harness();
    let key = harness.custodian(1, 1);
    assert_eq!(
        harness.write(&requester(1), 1, 1, BUCKET),
        PutOutcome::Stored
    );
    harness.directory.remove(1, 1);
    let reader = PeerId::random();
    let request = harness.read_request(&reader, 1, 1, GOOD_PROOF);
    assert_eq!(
        harness.service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
    // One verify, against a key that is not the revoked one: the work
    // of a bad proof, whatever the node holds.
    let asked = harness.verifier.asked();
    assert_eq!(asked.len(), 1);
    assert_ne!(asked[0], key);
}

#[test]
fn a_read_challenge_is_single_use_and_bound_to_its_peer() {
    let harness = harness();
    harness.custodian(1, 1);
    let reader = PeerId::random();
    let request = harness.read_request(&reader, 1, 1, GOOD_PROOF);
    assert_eq!(
        harness.service.read(&request, &PeerId::random()).unwrap(),
        ReadOutcome::Denied
    );
    assert!(matches!(
        harness.service.read(&request, &reader).unwrap(),
        ReadOutcome::Blobs(_)
    ));
    assert_eq!(
        harness.service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}

#[test]
fn a_mailbox_read_challenge_cannot_open_an_intro_read() {
    let harness = harness();
    harness.custodian(1, 1);
    let reader = PeerId::random();
    let nonce = harness
        .book
        .issue(
            pigeon_proto::mailbox_v1::ChallengePurpose::MailboxRead,
            queue_key(1, 1).as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let mut request = harness.read_request(&reader, 1, 1, GOOD_PROOF);
    request.challenge_nonce = nonce;
    assert_eq!(
        harness.service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}
