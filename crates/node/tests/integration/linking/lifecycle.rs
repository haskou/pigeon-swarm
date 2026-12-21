// SPDX-License-Identifier: AGPL-3.0-only
//! The life of a temporary linking bundle at the node: retry, lifetime, close, the periodic sweep
//! and the restart.
//!
//! Sections, in order: `lifecycle`, `housekeeping`.

use super::quota;
use crate::common;

use common::{
    WAIT,
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied},
    linking::{
        BUNDLE_SIGNATURE_AT, INVITATION_WINDOW_MS, Invitation, LIFETIME_MS, NoStoredAccounts,
        ROOMY_RATE, advance_ms, assert_tokens_left, blobs_of, close, close_as, close_challenge,
        deliver_blob, deliver_from, fetch, fetched_bundle, free_slots, now_ms, publish, publish_as,
        publish_from, published_from, put, put_device, queue_key, read, read_challenge, read_with,
        reserve, reserve_device, stored_intro_rows, with_malleated_scalar,
    },
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{clock::Clock, identity_records::linking_bundle::verified::LINKING_DEVICE_ID};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    connection_gate::{SourceKeys, SourcePrefix},
    intro::{QueueKind, sweep::run_expiry_sweep},
    linking::{LinkingLimits, LinkingMode, LinkingParts, LinkingService, PublishRate},
    mailbox_v1::Peers,
};
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, PutIntro, ReadIntro, Request, ReserveIntro, Response,
    limits::ACCOUNT_ID_BYTES,
};
use std::{
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

// ---------------------------------------------------------------------- Section `lifecycle`
//
// The life of a temporary linking bundle at the node (ADR 0025): the byte-identical retry
// (§2.6.1 step 9, §2.9), the lifetime from `received_at` with lazy expiry (§2.6.3), the close
// with its challenge (§2.6.5), the per-prefix slots they release (§2.6.6) and the refusal of a
// node in private linking mode (ND1, ADR 0026 §1.2).
//
// The clock is the test's `ManualClock`, so every boundary is exact: the invitation window is
// `[r, r + 120 000)` and the grace `[r + 120 000, r + 180 000)` in milliseconds (`r` is the
// moment the node took the bundle). Bundles come from `TemporaryIdentity` and
// `sign_linking_bundle`; proofs from the temporary identity's own signing methods; no stub, no
// fake signature. ----------------------------------------------------------------------

const PREFIX_A: SourcePrefix = SourcePrefix::V4(7);
const PREFIX_B: SourcePrefix = SourcePrefix::V4(8);
const PREFIX_C: SourcePrefix = SourcePrefix::V4(9);

fn published(node: &IntroNode, source: SourcePrefix) -> Invitation {
    let invitation = Invitation::now(node);
    assert_eq!(
        publish_from(node, Some(source), invitation.bytes()),
        Response::PublishLinkingBundle
    );
    invitation
}

/// Whether `source` can still publish one more bundle (and does, taking a slot).
fn takes_a_slot(node: &IntroNode, source: SourcePrefix) -> bool {
    let invitation = Invitation::now(node);
    match publish_from(node, Some(source), invitation.bytes()) {
        Response::PublishLinkingBundle => true,
        other => {
            assert_eq!(other, quota());
            false
        }
    }
}

#[test]
fn other_bytes_with_a_shifted_signature_scalar_for_a_live_account_are_denied_and_change_nothing() {
    // A7: the takeover attempts of §2.10: re-signed created_at (in the publish
    // tests) and the `s + L` twin of the live bytes. The original stays, with
    // its binding and its device key.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    let twin = with_malleated_scalar(invitation.bytes(), BUNDLE_SIGNATURE_AT);
    assert_eq!(publish(&node, &twin), denied());
    let resigned = invitation.resigned_at(now_ms(&node) + 1);
    assert_eq!(publish(&node, &resigned), denied());
    let fetched = fetched_bundle(&node, &invitation.temporary_id());
    assert_eq!(fetched.as_bytes(), invitation.bytes());
    // The binding and the device key are unchanged: the original key reads.
    assert_eq!(blobs_of(&read(&node, &invitation)), 0);
}

#[test]
fn a_byte_identical_retry_is_applied_and_changes_neither_the_lifetime_nor_the_count() {
    // A10, B2, B3-lazy: the retry at r + 100 s answers as applied; the fetch
    // window still closes at r + 120 s and the queue at r + 180 s; the prefix
    // holds one slot for it, released once.
    let node = IntroNode::new(&[]);
    let first = published(&node, PREFIX_A);
    advance_ms(&node, 100_000);
    assert_eq!(
        publish_from(&node, Some(PREFIX_A), first.bytes()),
        Response::PublishLinkingBundle
    );
    // The retry took no second slot: a second bundle fits, a third does not.
    let second = published(&node, PREFIX_A);
    assert!(!takes_a_slot(&node, PREFIX_A));

    advance_ms(&node, INVITATION_WINDOW_MS - 100_000 - 1);
    assert_eq!(
        fetched_bundle(&node, &first.temporary_id()).as_bytes(),
        first.bytes()
    );
    advance_ms(&node, 1);
    assert_eq!(fetch(&node, &first.temporary_id()), denied(), "r + 120 000");
    // In the grace the queue still reads.
    assert_eq!(blobs_of(&read(&node, &first)), 0);
    advance_ms(&node, LIFETIME_MS - INVITATION_WINDOW_MS - 1);
    assert_eq!(blobs_of(&read(&node, &first)), 0, "r + 179 999");
    advance_ms(&node, 1);
    assert_eq!(read(&node, &first), denied(), "r + 180 000");
    // The slot was released exactly once: one slot is free, not two.
    assert!(takes_a_slot(&node, PREFIX_A));
    assert!(!takes_a_slot(&node, PREFIX_A));
    let _ = second;
}

#[test]
fn a_retry_from_another_prefix_is_applied_and_moves_no_count() {
    // A11 (§2.6.1 step 9): the retry belongs to the prefix that published.
    let node = IntroNode::new(&[]);
    let first = published(&node, PREFIX_A);
    assert_eq!(
        publish_from(&node, Some(PREFIX_B), first.bytes()),
        Response::PublishLinkingBundle
    );
    // PREFIX_B still publishes its own two; PREFIX_A holds one.
    assert!(takes_a_slot(&node, PREFIX_B));
    assert!(takes_a_slot(&node, PREFIX_B));
    assert!(!takes_a_slot(&node, PREFIX_B));
    assert!(takes_a_slot(&node, PREFIX_A));
    assert!(!takes_a_slot(&node, PREFIX_A));
}

#[test]
fn a_retry_while_the_prefix_holds_two_live_bundles_is_applied() {
    // A13: step 9 comes before the cap of step 11.
    let node = IntroNode::new(&[]);
    let first = published(&node, PREFIX_A);
    let second = published(&node, PREFIX_A);
    assert!(!takes_a_slot(&node, PREFIX_A));
    for invitation in [&first, &second] {
        assert_eq!(
            publish_from(&node, Some(PREFIX_A), invitation.bytes()),
            Response::PublishLinkingBundle
        );
    }
}

#[test]
fn a_retry_of_an_expired_unswept_bundle_is_a_new_publish_with_a_new_lifetime() {
    // A14 (§2.9 row 3, §2.6.3 lazy expiry): the bundle expired at r + 180 s and
    // no sweep ran; its created_at is still inside W, so the same bytes are
    // taken again. The answer is never "applied" with nothing live behind it.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    advance_ms(&node, LIFETIME_MS + 1_000);
    assert_eq!(fetch(&node, &invitation.temporary_id()), denied());
    assert_eq!(
        publish_from(&node, Some(PREFIX_A), invitation.bytes()),
        Response::PublishLinkingBundle
    );
    // New r: still fetchable 100 s later, which the old r would not allow.
    advance_ms(&node, 100_000);
    assert_eq!(
        fetched_bundle(&node, &invitation.temporary_id()).as_bytes(),
        invitation.bytes()
    );
    assert_eq!(blobs_of(&read(&node, &invitation)), 0);
}

#[test]
fn the_fetch_window_closes_at_one_hundred_twenty_seconds_and_the_grace_keeps_the_queue() {
    // A23, B2: fetch at r + 119 999 ms is served, at r + 120 000 and r + 121 000
    // it is denied, while the queue still reads, takes a reservation and a blob.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    advance_ms(&node, INVITATION_WINDOW_MS - 1);
    assert_eq!(
        fetched_bundle(&node, &invitation.temporary_id()).as_bytes(),
        invitation.bytes()
    );
    advance_ms(&node, 1);
    assert_eq!(fetch(&node, &invitation.temporary_id()), denied());
    advance_ms(&node, 1_000);
    assert_eq!(fetch(&node, &invitation.temporary_id()), denied());
    assert_eq!(
        deliver_blob(&node, &invitation.temporary_id()),
        Response::PutIntro
    );
    assert_eq!(blobs_of(&read(&node, &invitation)), 1);
}

#[test]
fn the_lifetime_runs_from_the_moment_the_node_took_the_bundle_not_from_created_at() {
    // A24 (§2.6.3, value 6#11): a created_at 290 s in the past does not shorten
    // the invitation, one 290 s in the future does not lengthen it.
    let node = IntroNode::new(&[]);
    let now = now_ms(&node);
    let past = Invitation::at(node.clock.as_ref(), now - 290_000);
    let future = Invitation::at(node.clock.as_ref(), now + 290_000);
    for invitation in [&past, &future] {
        assert_eq!(
            publish(&node, invitation.bytes()),
            Response::PublishLinkingBundle
        );
    }
    advance_ms(&node, 100_000);
    assert_eq!(
        fetched_bundle(&node, &past.temporary_id()).as_bytes(),
        past.bytes(),
        "created_at in the past, served at r + 100 s"
    );
    advance_ms(&node, 21_000);
    assert_eq!(
        fetch(&node, &future.temporary_id()),
        denied(),
        "created_at in the future, denied at r + 121 s"
    );
}

#[test]
fn every_request_on_the_queue_works_one_millisecond_before_the_grace_ends_and_none_at_its_end() {
    // B3, lazy part (§2.6.3): at r + 179 999 ms reserve, put, read and close
    // work; at r + 180 000 the queue is unbound, its blobs and shares are gone
    // and the prefix slot is free again, with no sweep running.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    assert_eq!(
        deliver_blob(&node, &invitation.temporary_id()),
        Response::PutIntro
    );
    assert!(node.intro.slice_bytes(QueueKind::Linking) > 0);
    advance_ms(&node, LIFETIME_MS - 1);
    assert!(matches!(
        reserve(&node, &invitation.temporary_id()),
        Response::ReserveIntro { .. }
    ));
    assert_eq!(blobs_of(&read(&node, &invitation)), 1);
    advance_ms(&node, 1);
    let account = invitation.temporary_id();
    assert_eq!(reserve(&node, &account), denied());
    assert_eq!(put(&node, &account), denied());
    assert_eq!(read(&node, &invitation), denied());
    assert_eq!(close(&node, &invitation), denied());
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(node.intro.prefix_bytes(PREFIX_A), 0);
    assert!(takes_a_slot(&node, PREFIX_A));
}

#[test]
fn a_put_intro_that_is_the_first_request_at_the_end_of_the_grace_is_denied_and_frees_the_slice() {
    // B3, lazy part, PutIntro alone (§2.6.3): the ticket was reserved at
    // r + 179 999 ms; the first request after it is the PutIntro at
    // r + 180 000 ms, so nothing else has expired the queue. The put itself
    // must run the lazy expiry: it is denied, the blob is not stored and the
    // reservation and the slice are released.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    let account = invitation.temporary_id();
    advance_ms(&node, LIFETIME_MS - 1);
    let writer = PeerId::random();
    let reserve_request = Request::ReserveIntro(ReserveIntro {
        account_id: account,
        device_id: LINKING_DEVICE_ID,
    });
    let Response::ReserveIntro { ticket } = node.handle(&writer, &reserve_request) else {
        panic!("a reservation one millisecond before the end of the grace is served");
    };
    advance_ms(&node, 1);
    let put_request = Request::PutIntro(PutIntro {
        account_id: account,
        device_id: LINKING_DEVICE_ID,
        ticket,
        blob: vec![0x5A; INTRO_BLOB_BYTES],
    });
    assert_eq!(node.handle(&writer, &put_request), denied());
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(node.intro.prefix_bytes(PREFIX_A), 0);
}

#[test]
fn the_queue_of_an_account_without_a_binding_or_with_another_device_id_is_denied() {
    // A25 (ADR 0021 §2.7, ADR 0025 §2.1): no binding, no queue; and the binding
    // is for device 1 whatever device id the request names.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    let account = invitation.temporary_id();
    assert_eq!(reserve(&node, &account), denied(), "before the publish");
    assert_eq!(put(&node, &account), denied(), "before the publish");
    assert_eq!(read(&node, &invitation), denied(), "before the publish");

    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert!(matches!(
        reserve(&node, &account),
        Response::ReserveIntro { .. }
    ));
    assert_eq!(reserve_device(&node, &account, 2), denied());
    assert_eq!(put_device(&node, &account, 2), denied());
    let reader = PeerId::random();
    let challenge = Request::Challenge(ChallengeRequest::IntroRead(
        pigeon_crypto::intro_queue_key::intro_queue_key(&account, 2),
    ));
    let Response::Challenge { nonce } = node.handle(&reader, &challenge) else {
        panic!("no challenge");
    };
    let proof = invitation
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    let request = Request::ReadIntro(ReadIntro {
        account_id: account,
        device_id: 2,
        auth_proof: *proof.as_bytes(),
        challenge_nonce: nonce,
    });
    assert_eq!(node.handle(&reader, &request), denied());
}

#[test]
fn a_close_frees_the_prefix_slot_so_the_third_bundle_is_taken() {
    // A28, second half (§2.6.6): after one close the prefix holds one.
    let node = IntroNode::new(&[]);
    let first = published(&node, PREFIX_A);
    let _second = published(&node, PREFIX_A);
    assert!(!takes_a_slot(&node, PREFIX_A));
    assert_eq!(close(&node, &first), Response::CloseLinking);
    assert_eq!(fetch(&node, &first.temporary_id()), denied());
    assert!(takes_a_slot(&node, PREFIX_A));
    assert!(!takes_a_slot(&node, PREFIX_A));
}

#[test]
fn a_close_deletes_the_blobs_and_releases_the_writer_shares() {
    // §2.6.3: close deletes the bundle, the binding, every blob and gives the
    // writers' shares back.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    assert_eq!(
        deliver_blob(&node, &invitation.temporary_id()),
        Response::PutIntro
    );
    assert!(node.intro.prefix_bytes(PREFIX_A) > 0);
    assert_eq!(close(&node, &invitation), Response::CloseLinking);
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(node.intro.prefix_bytes(PREFIX_A), 0);
    assert_eq!(read(&node, &invitation), denied());
}

#[test]
fn a_republished_bundle_after_a_close_has_an_empty_queue_and_costs_the_replayer() {
    // A15 (§2.9): the same bytes within W are a new publish; the old blobs do
    // not come back, and the slot is the replayer's prefix, not the first one.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    assert_eq!(
        deliver_blob(&node, &invitation.temporary_id()),
        Response::PutIntro
    );
    assert_eq!(close(&node, &invitation), Response::CloseLinking);
    assert_eq!(
        publish_from(&node, Some(PREFIX_C), invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(blobs_of(&read(&node, &invitation)), 0);
    // PREFIX_C holds one, PREFIX_A none.
    assert!(takes_a_slot(&node, PREFIX_C));
    assert!(!takes_a_slot(&node, PREFIX_C));
    assert!(takes_a_slot(&node, PREFIX_A));
    assert!(takes_a_slot(&node, PREFIX_A));
}

#[test]
fn a_close_proof_for_another_node_or_another_key_is_denied_and_the_bundle_stays() {
    // A16, A17: the proof is bound to this node's peer id and to the temporary
    // device key of the bundle.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    let other = Invitation::now(&node);
    let account = invitation.temporary_id();
    let requester = PeerId::random();

    let nonce = close_challenge(&node, &requester, &account);
    let for_another_node = invitation
        .temporary
        .sign_linking_close(&PeerId::random().to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            *for_another_node.as_bytes(),
            nonce
        ),
        denied(),
        "proof over another node peer id"
    );

    // The node peer id of the proof is the node's own, never the requester's:
    // a proof over the connection's remote peer id is as wrong as one over a
    // stranger's.
    let nonce = close_challenge(&node, &requester, &account);
    let for_the_requester = invitation
        .temporary
        .sign_linking_close(&requester.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            *for_the_requester.as_bytes(),
            nonce
        ),
        denied(),
        "proof over the requester's own peer id"
    );

    let nonce = close_challenge(&node, &requester, &account);
    let by_another_key = other
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            *by_another_key.as_bytes(),
            nonce
        ),
        denied(),
        "proof of another temporary identity sent with this account"
    );
    assert_eq!(
        fetched_bundle(&node, &account).as_bytes(),
        invitation.bytes(),
        "the bundle is live"
    );
    // Control: the honest close works.
    assert_eq!(close(&node, &invitation), Response::CloseLinking);
}

#[test]
fn a_close_nonce_of_another_purpose_peer_subject_or_age_is_denied() {
    // A18 (§2.6.5 step 2): purpose, authenticated PeerId, subject and ttl all
    // have to match. A refused close leaves the bundle live.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    let other = published(&node, PREFIX_B);
    let account = invitation.temporary_id();
    let requester = PeerId::random();
    let proof_for = |nonce: &_| {
        *invitation
            .temporary
            .sign_linking_close(&node.peer.to_bytes(), nonce)
            .unwrap()
            .as_bytes()
    };

    // The INTRO_READ nonce of the same queue.
    let intro_nonce = read_challenge(&node, &requester, &account);
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            proof_for(&intro_nonce),
            intro_nonce
        ),
        denied(),
        "intro read nonce"
    );
    // A LINKING_CLOSE nonce issued to another peer.
    let strangers_nonce = close_challenge(&node, &PeerId::random(), &account);
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            proof_for(&strangers_nonce),
            strangers_nonce
        ),
        denied(),
        "nonce of another peer"
    );
    // A LINKING_CLOSE nonce for another subject.
    let other_nonce = close_challenge(&node, &requester, &other.temporary_id());
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            proof_for(&other_nonce),
            other_nonce
        ),
        denied(),
        "nonce of another subject"
    );
    // A LINKING_CLOSE nonce one millisecond past the ttl.
    let old_nonce = close_challenge(&node, &requester, &account);
    let ttl_ms = node.config.challenge_ttl_secs * 1_000;
    advance_ms(&node, ttl_ms + 1);
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            proof_for(&old_nonce),
            old_nonce
        ),
        denied(),
        "nonce at ttl + 1 ms"
    );
    assert_eq!(
        fetched_bundle(&node, &account).as_bytes(),
        invitation.bytes()
    );
}

#[test]
fn a_close_nonce_works_one_millisecond_before_its_ttl_and_not_one_after() {
    // B8 (ADR 0021 §2.4): the boundary of the nonce of purpose 4.
    let node = IntroNode::new(&[]);
    let ttl_ms = node.config.challenge_ttl_secs * 1_000;
    for (offset, expected) in [(ttl_ms - 1, Response::CloseLinking), (ttl_ms + 1, denied())] {
        let invitation = published(&node, PREFIX_A);
        let requester = PeerId::random();
        let account = invitation.temporary_id();
        let nonce = close_challenge(&node, &requester, &account);
        let proof = invitation
            .temporary
            .sign_linking_close(&node.peer.to_bytes(), &nonce)
            .unwrap();
        advance_ms(&node, offset);
        assert_eq!(
            close_as(&node, &requester, &account, *proof.as_bytes(), nonce),
            expected,
            "nonce read at {offset} ms"
        );
        // Free the prefix slot of the case that stayed live.
        let _ = close(&node, &invitation);
    }
}

#[test]
fn the_challenge_book_caps_apply_to_close_nonces() {
    // B8 (ADR 0021 §2.4): two open challenges in all, two per peer and two per source prefix (every
    // request here comes from prefix 7); a third from the peer that holds most drops its oldest.
    let node = IntroNode::new(&[
        "--max-challenges",
        "2",
        "--max-challenges-per-peer",
        "2",
        "--max-challenges-per-prefix",
        "2",
    ]);
    let invitation = published(&node, PREFIX_A);
    let account = invitation.temporary_id();
    let busy = PeerId::random();
    let first = close_challenge(&node, &busy, &account);
    let second = close_challenge(&node, &busy, &account);
    let third = close_challenge(&node, &busy, &account);
    let proof = |nonce: &_| {
        *invitation
            .temporary
            .sign_linking_close(&node.peer.to_bytes(), nonce)
            .unwrap()
            .as_bytes()
    };
    assert_eq!(
        close_as(&node, &busy, &account, proof(&first), first),
        denied(),
        "the oldest nonce of the peer was dropped"
    );
    // A different peer of the same prefix asking at the prefix limit makes room by dropping the
    // oldest challenge of the prefix.
    let quiet = PeerId::random();
    let quiet_nonce = close_challenge(&node, &quiet, &account);
    assert_eq!(
        close_as(&node, &busy, &account, proof(&second), second),
        denied(),
        "dropped to make room at the prefix limit"
    );
    assert_eq!(
        close_as(&node, &busy, &account, proof(&third), third),
        Response::CloseLinking,
        "the newest nonce of the peer is still good"
    );
    let _ = quiet_nonce;
}

#[test]
fn a_valid_nonce_with_a_bad_proof_is_denied_and_the_nonce_is_spent() {
    // A19 (§2.6.5 step 2): the nonce is consumed by the attempt, so a failed
    // proof cannot be retried on the same nonce, honest or not.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    let account = invitation.temporary_id();
    let requester = PeerId::random();
    let nonce = close_challenge(&node, &requester, &account);
    let good = invitation
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &nonce)
        .unwrap();
    let mut bad = *good.as_bytes();
    bad[0] ^= 0xFF;
    assert_eq!(close_as(&node, &requester, &account, bad, nonce), denied());
    assert_eq!(
        close_as(&node, &requester, &account, *good.as_bytes(), nonce),
        denied(),
        "the nonce is spent"
    );
    assert_eq!(
        fetched_bundle(&node, &account).as_bytes(),
        invitation.bytes()
    );
}

#[test]
fn a_read_proof_is_not_a_close_proof_and_a_close_proof_is_not_a_read_proof() {
    // A20 (§2.12): the two proofs have different domains, so neither works for
    // the other request even with the right key, node and a fresh nonce.
    let node = IntroNode::new(&[]);
    let invitation = published(&node, PREFIX_A);
    let account = invitation.temporary_id();
    let requester = PeerId::random();

    let close_nonce = close_challenge(&node, &requester, &account);
    let read_proof = invitation
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &close_nonce)
        .unwrap();
    assert_eq!(
        close_as(
            &node,
            &requester,
            &account,
            *read_proof.as_bytes(),
            close_nonce
        ),
        denied(),
        "read proof as close proof"
    );

    let read_nonce = read_challenge(&node, &requester, &account);
    let close_proof = invitation
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &read_nonce)
        .unwrap();
    assert_eq!(
        read_with(
            &node,
            &requester,
            &account,
            *close_proof.as_bytes(),
            read_nonce
        ),
        denied(),
        "close proof as read proof"
    );
}

#[test]
fn a_close_naming_a_stored_accounts_queue_is_denied_and_leaves_its_blobs() {
    // A21 (§2.6.5 step 3): only a live linking bundle can be closed; a stored
    // account's custodian queue is untouched whatever the proof.
    let node = IntroNode::new(&[]);
    let (alice, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&alice, &device);
    assert_eq!(
        deliver_blob(&node, &alice.account_id_bytes()),
        Response::PutIntro
    );

    let attacker = Invitation::now(&node);
    let requester = PeerId::random();
    let nonce = close_challenge(&node, &requester, &alice.account_id_bytes());
    let proof = attacker
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        close_as(
            &node,
            &requester,
            &alice.account_id_bytes(),
            *proof.as_bytes(),
            nonce
        ),
        denied()
    );
    let reader = PeerId::random();
    let nonce = read_challenge(&node, &reader, &alice.account_id_bytes());
    let proof = alice.intro_read_proof(&device, 1, &node.peer, &nonce);
    assert_eq!(
        blobs_of(&read_with(
            &node,
            &reader,
            &alice.account_id_bytes(),
            proof,
            nonce
        )),
        1
    );
}

// --- private linking mode (ND1, A27) ---

/// A mailbox service of the same node whose linking service is in `mode`.
fn mailbox_with_mode(
    node: &IntroNode,
    mode: LinkingMode,
) -> (
    pigeon_node::mailbox_v1::MailboxV1Service,
    Arc<ChallengeBook>,
) {
    let clock: Arc<dyn Clock> = node.clock.clone();
    let challenges = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: std::time::Duration::from_secs(30),
                max_outstanding: 16,
                max_per_peer: 4,
                max_per_prefix: 4,
                prefixes: pigeon_node::connection_gate::PrefixLengths::new(32, 56).unwrap(),
            },
            clock.clone(),
            crate::common::test_nonce_source(),
        )
        .unwrap(),
    );
    let linking = LinkingService::new(LinkingParts {
        clock,
        challenges: challenges.clone(),
        intro: node.intro.clone(),
        window: node.config.write.replay_window().unwrap(),
        mode,
        accounts: Arc::new(NoStoredAccounts),
        limits: LinkingLimits {
            publish_rate: PublishRate::default(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 512,
        },
    });
    (
        node.mailbox.clone().serving_linking(Arc::new(linking)),
        challenges,
    )
}

fn ask(
    node: &IntroNode,
    service: &pigeon_node::mailbox_v1::MailboxV1Service,
    request: &Request,
) -> Response {
    let remote = PeerId::random();
    service.handle(
        Peers {
            local: &node.peer,
            remote: &remote,
            source: Some(SourceKeys::single_level(PREFIX_A)),
            replica_treatment: false,
        },
        request,
    )
}

#[test]
fn a_node_in_private_linking_mode_denies_every_linking_request_and_keeps_no_state() {
    // A27, D14 (ND1, option A): DENIED like a node without the service; no
    // binding, no nonce.
    let node = IntroNode::new(&[]);
    let (private, book) = mailbox_with_mode(&node, LinkingMode::Private);
    let invitation = Invitation::now(&node);
    let account = invitation.temporary_id();

    let publish_request = Request::PublishLinkingBundle(
        pigeon_proto::mailbox_v1::LinkingBundleBytes::new(*invitation.bytes()),
    );
    assert_eq!(ask(&node, &private, &publish_request), denied());
    let fetch_request = Request::FetchLinkingBundle(pigeon_proto::mailbox_v1::FetchLinkingBundle {
        account_id: account,
    });
    assert_eq!(ask(&node, &private, &fetch_request), denied());
    let challenge_request = Request::Challenge(ChallengeRequest::LinkingClose(queue_key(&account)));
    assert_eq!(ask(&node, &private, &challenge_request), denied());
    assert_eq!(book.open_challenges(), 0, "no nonce was issued");
    let close_request = Request::CloseLinking(pigeon_proto::mailbox_v1::CloseLinking {
        account_id: account,
        auth_proof: [0; 64],
        challenge_nonce: pigeon_proto::challenge::ChallengeNonce::new([0; 32]),
    });
    assert_eq!(ask(&node, &private, &close_request), denied());

    // No state: nothing is bound at the node's intro service, and the same
    // bundle is a fresh publish on a public service of the node.
    assert_eq!(read(&node, &invitation), denied());
    assert_eq!(fetch(&node, &account), denied());
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
}

// ----------------------------------------------------------------------
// Section `housekeeping`
//
// The end of a temporary linking queue, tests first (ADR 0025 §2.6.3 and
// §2.6.6, ADR 0021 §2.7).
//
// - **B3, sweep half**: at the end of the grace the periodic sweep of the node
//   (`IntroService::expire`, what `run_expiry_sweep` calls) deletes the queue,
//   its blobs and every writer's share with no request at all. The lazy half
//   (a request finds the grace over) is in section `lifecycle` of this file.
// - **A22**: two concurrent valid closes, a close racing the grace sweep and a
//   close after a restart delete once and release once, so a prefix is still
//   capped at two live bundles afterwards (planted bug D11, a double release).
// - **A35**: after a restart no bundle, binding, linking row, count or bucket
//   survives, and `FetchLinkingBundle` and `ReadIntro` are `DENIED` (planted bug
//   D16, a restart that keeps the rows).
//
// The clock is the test's `ManualClock`; every bundle is signed by a real
// `TemporaryIdentity`, every close proof by its own `sign_linking_close`.
// ----------------------------------------------------------------------

/// The source prefix that publishes the bundles.
const PUBLISHER: u32 = 70;
/// Two source prefixes that write into the temporary queues.
const WRITER_ONE: u32 = 71;
const WRITER_TWO: u32 = 72;

/// The size of the blobs these tests write.
const BLOB: u64 = INTRO_BLOB_BYTES as u64;

fn writer_prefix(writer: u32) -> SourcePrefix {
    SourcePrefix::V4(writer)
}

fn blob() -> Vec<u8> {
    vec![0x5A; INTRO_BLOB_BYTES]
}

fn write(node: &IntroNode, account: &[u8; ACCOUNT_ID_BYTES], writer: u32) {
    assert_eq!(
        deliver_from(node, account, writer, blob()),
        Response::PutIntro,
        "a write from prefix {writer}"
    );
}

/// Every share and total the queue held is back: nothing in the ledger, nothing
/// in the file.
fn assert_nothing_held(node: &IntroNode) {
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 0, "reserve");
    assert_eq!(node.intro.prefix_bytes(writer_prefix(WRITER_ONE)), 0);
    assert_eq!(node.intro.prefix_bytes(writer_prefix(WRITER_TWO)), 0);
    assert_eq!(stored_intro_rows(node), 0, "rows of intro.db");
}

#[test]
fn the_sweep_deletes_the_queue_its_blobs_and_every_share_at_the_end_of_the_grace_with_no_request() {
    // B3, sweep half (§2.6.3): one millisecond before the end nothing goes; at
    // the end one sweep deletes the blobs of two writers and gives both shares
    // back. Only the node's own state is read here (the ledger and the file),
    // so no request can have expired the queue lazily.
    let node = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&node, PUBLISHER);
    let account = invitation.temporary_id();
    write(&node, &account, WRITER_ONE);
    write(&node, &account, WRITER_TWO);
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 2 * BLOB);

    advance_ms(&node, LIFETIME_MS - 1);
    node.intro.expire().unwrap();
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 2 * BLOB);
    assert_eq!(stored_intro_rows(&node), 2);

    advance_ms(&node, 1);
    node.intro.expire().unwrap();
    assert_nothing_held(&node);
}

#[test]
fn the_sweep_leaves_a_live_invitation_and_a_stranger_queue_alone() {
    // The grace end of one invitation is not the end of another one, and the
    // sweep touches no queue of a device.
    let node = IntroNode::new(&ROOMY_RATE);
    let old = published_from(&node, PUBLISHER);
    write(&node, &old.temporary_id(), WRITER_ONE);
    advance_ms(&node, 100_000);
    let young = published_from(&node, PUBLISHER);
    write(&node, &young.temporary_id(), WRITER_ONE);

    advance_ms(&node, LIFETIME_MS - 100_000);
    node.intro.expire().unwrap();

    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), BLOB);
    assert_eq!(node.intro.prefix_bytes(writer_prefix(WRITER_ONE)), BLOB);
    assert_eq!(stored_intro_rows(&node), 1);
    assert_eq!(common::linking::blobs_of(&read(&node, &young)), 1);
    assert_eq!(read(&node, &old), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_periodic_task_of_the_node_deletes_the_queue_at_the_end_of_the_grace() {
    // The task `main` spawns (`run_expiry_sweep` over the intro service the
    // production wiring built) reaches the end of a linking queue by itself.
    let node = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&node, PUBLISHER);
    write(&node, &invitation.temporary_id(), WRITER_ONE);
    advance_ms(&node, LIFETIME_MS);

    let sweeping = tokio::spawn(run_expiry_sweep(
        Arc::clone(&node.intro),
        Duration::from_millis(10),
    ));
    let deadline = Instant::now() + WAIT;
    while node.intro.slice_bytes(QueueKind::Linking) != 0 {
        assert!(
            Instant::now() < deadline,
            "the sweep never deleted the queue"
        );
        tokio::task::yield_now().await;
    }
    sweeping.abort();
    assert_nothing_held(&node);
}

/// A close request that is ready to send: the nonce was issued to `requester`
/// and the proof is the temporary device key's, bound to this node.
struct ReadyClose {
    requester: PeerId,
    proof: [u8; 64],
    nonce: pigeon_proto::challenge::ChallengeNonce,
}

fn ready_close(node: &IntroNode, invitation: &Invitation) -> ReadyClose {
    let requester = PeerId::random();
    let nonce = close_challenge(node, &requester, &invitation.temporary_id());
    let proof = invitation
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &nonce)
        .unwrap();
    ReadyClose {
        requester,
        proof: *proof.as_bytes(),
        nonce,
    }
}

fn send(node: &IntroNode, invitation: &Invitation, ready: &ReadyClose) -> Response {
    close_as(
        node,
        &ready.requester,
        &invitation.temporary_id(),
        ready.proof,
        ready.nonce,
    )
}

#[test]
fn two_concurrent_valid_closes_delete_once_and_release_once() {
    // A22: both closes carry their own valid nonce and proof, and both reach
    // the delete together. One answers `CloseLinking`, the other `DENIED`; the
    // other invitation of the same prefix and the same writer keeps its slot,
    // its blob and its share.
    let node = IntroNode::new(&ROOMY_RATE);
    let closed = published_from(&node, PUBLISHER);
    let kept = published_from(&node, PUBLISHER);
    write(&node, &closed.temporary_id(), WRITER_ONE);
    write(&node, &kept.temporary_id(), WRITER_ONE);
    let ready = [ready_close(&node, &closed), ready_close(&node, &closed)];

    let barrier = Barrier::new(2);
    let answers: Vec<Response> = thread::scope(|scope| {
        let handles: Vec<_> = ready
            .iter()
            .map(|ready| {
                scope.spawn(|| {
                    barrier.wait();
                    send(&node, &closed, ready)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(
        answers
            .iter()
            .filter(|answer| **answer == Response::CloseLinking)
            .count(),
        1,
        "exactly one close deletes: {answers:?}"
    );
    assert_eq!(
        answers.iter().filter(|answer| **answer == denied()).count(),
        1
    );
    assert_exactly_the_kept_invitation_is_left(&node, &kept);
}

/// One invitation of `PUBLISHER` with one blob of `WRITER_ONE` is all that is
/// left: its slice, its share, its row and its place in the prefix cap.
fn assert_exactly_the_kept_invitation_is_left(node: &IntroNode, kept: &Invitation) {
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), BLOB, "reserve");
    assert_eq!(
        node.intro.prefix_bytes(writer_prefix(WRITER_ONE)),
        BLOB,
        "share of the writer"
    );
    assert_eq!(stored_intro_rows(node), 1, "rows");
    assert_eq!(common::linking::blobs_of(&read(node, kept)), 1);
    assert_eq!(
        free_slots(node, PUBLISHER, 5),
        1,
        "the prefix holds the kept bundle, so one place is free and not two"
    );
}

#[test]
fn a_close_racing_the_grace_sweep_deletes_once_and_releases_once() {
    // A22: the close and the sweep meet at the very end of the grace. Whichever
    // reaches the invitation first deletes it; the close is `DENIED` (the grace
    // is over by the node's clock) and nothing is released twice.
    let node = IntroNode::new(&ROOMY_RATE);
    let ending = published_from(&node, PUBLISHER);
    write(&node, &ending.temporary_id(), WRITER_ONE);
    advance_ms(&node, 100_000);
    let kept = published_from(&node, PUBLISHER);
    write(&node, &kept.temporary_id(), WRITER_ONE);
    advance_ms(&node, 70_000);
    let ready = ready_close(&node, &ending);
    advance_ms(&node, LIFETIME_MS - 170_000);

    let barrier = Barrier::new(2);
    let answer = thread::scope(|scope| {
        let sweeping = scope.spawn(|| {
            barrier.wait();
            node.intro.expire().unwrap()
        });
        let closing = scope.spawn(|| {
            barrier.wait();
            send(&node, &ending, &ready)
        });
        sweeping.join().unwrap();
        closing.join().unwrap()
    });

    assert_eq!(answer, denied());
    assert_exactly_the_kept_invitation_is_left(&node, &kept);
}

#[test]
fn a_close_and_then_the_sweep_of_the_same_invitation_release_once() {
    // A22: the invitation was closed; its grace end passes later and the sweep
    // finds nothing of it to release again.
    let node = IntroNode::new(&ROOMY_RATE);
    let closed = published_from(&node, PUBLISHER);
    write(&node, &closed.temporary_id(), WRITER_ONE);
    advance_ms(&node, 100_000);
    let kept = published_from(&node, PUBLISHER);
    write(&node, &kept.temporary_id(), WRITER_ONE);
    assert_eq!(close(&node, &closed), Response::CloseLinking);

    advance_ms(&node, LIFETIME_MS - 100_000);
    node.intro.expire().unwrap();

    assert_exactly_the_kept_invitation_is_left(&node, &kept);
}

#[test]
fn a_close_after_a_restart_is_denied_and_releases_nothing() {
    // A22, third half: the restart already deleted the invitation. The proof is
    // valid for the restarted node (it is bound to its identity), so only the
    // absence of the bundle refuses it.
    let first = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&first, PUBLISHER);
    write(&first, &invitation.temporary_id(), WRITER_ONE);
    let second = IntroNode::in_dir(first.into_data_dir(), &ROOMY_RATE);

    assert_eq!(close(&second, &invitation), denied());
    assert_nothing_held(&second);
    assert_eq!(free_slots(&second, PUBLISHER, 5), 2, "the cap is two");
}

#[test]
fn a_restart_leaves_no_bundle_binding_row_count_or_bucket() {
    // A35 (§2.6.3, §2.6.6, §2.6.7): bundles, bindings, counts and buckets live
    // in memory, and the rows of the temporary queue are deleted at the start.
    let first = IntroNode::new(&[]);
    let one = published_from(&first, PUBLISHER);
    let two = published_from(&first, PUBLISHER);
    write(&first, &one.temporary_id(), WRITER_ONE);
    write(&first, &two.temporary_id(), WRITER_TWO);
    assert_eq!(stored_intro_rows(&first), 2);

    let second = IntroNode::in_dir(first.into_data_dir(), &[]);

    // No bundle, no binding.
    for invitation in [&one, &two] {
        let account = invitation.temporary_id();
        assert_eq!(fetch(&second, &account), denied(), "fetch");
        assert_eq!(read(&second, invitation), denied(), "read");
        assert_eq!(reserve(&second, &account), denied(), "reserve");
        assert_eq!(close(&second, invitation), denied(), "close");
    }
    // No row, no share, no reserve held.
    assert_nothing_held(&second);
    // No bucket: the publisher has all five tokens of a fresh burst, which it
    // could not if the three spent ones had survived.
    assert_eq!(
        publish_as(&second, PUBLISHER, one.bytes()),
        Response::PublishLinkingBundle,
        "the same bundle is a new publish, not a retry of a surviving entry"
    );
    assert_tokens_left(&second, PUBLISHER, 4);
}

#[test]
fn a_restart_gives_the_prefix_its_two_places_back() {
    // A35, count half: the per-prefix count started at zero.
    let first = IntroNode::new(&ROOMY_RATE);
    published_from(&first, PUBLISHER);
    published_from(&first, PUBLISHER);
    assert_eq!(free_slots(&first, PUBLISHER, 5), 0);
    let second = IntroNode::in_dir(first.into_data_dir(), &ROOMY_RATE);
    assert_eq!(free_slots(&second, PUBLISHER, 5), 2);
}

#[test]
fn the_sweep_deletes_the_expired_entry_and_its_count_of_a_service_with_no_request() {
    // The registry half of B3, which a request cannot show (a request deletes
    // lazily): a service built over the node's intro queues registers itself
    // with the periodic expiry, and the sweep alone empties it at the grace end.
    let node = IntroNode::new(&ROOMY_RATE);
    let service = common::linking::linking_service(
        &node,
        Arc::new(common::linking::NoStoredAccounts),
        pigeon_node::linking::LinkingLimits {
            publish_rate: pigeon_node::linking::PublishRate::new(60, 20).unwrap(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 512,
        },
    );
    for _ in 0..2 {
        let invitation = Invitation::now(&node);
        let bundle = pigeon_proto::mailbox_v1::LinkingBundleBytes::new(*invitation.bytes());
        assert_eq!(
            service.publish(
                &bundle,
                Some(SourceKeys::single_level(SourcePrefix::V4(PUBLISHER)))
            ),
            pigeon_node::linking::PublishOutcome::Applied
        );
    }
    assert_eq!(service.live_invitations(), 2);

    advance_ms(&node, LIFETIME_MS - 1);
    node.intro.expire().unwrap();
    assert_eq!(service.live_invitations(), 2, "one millisecond early");

    advance_ms(&node, 1);
    node.intro.expire().unwrap();
    assert_eq!(service.live_invitations(), 0);
}

#[test]
fn a_dropped_linking_service_leaves_the_periodic_sweep() {
    // The intro service holds the registration weakly: it never keeps a
    // dropped service alive and the sweep survives its absence.
    let node = IntroNode::new(&ROOMY_RATE);
    let service = common::linking::linking_service(
        &node,
        Arc::new(common::linking::NoStoredAccounts),
        pigeon_node::linking::LinkingLimits {
            publish_rate: pigeon_node::linking::PublishRate::default(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 8,
        },
    );
    drop(service);
    assert_eq!(node.intro.expire().unwrap(), 0);
}
