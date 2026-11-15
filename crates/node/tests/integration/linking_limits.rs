// SPDX-License-Identifier: AGPL-3.0-only
//! The publish rate, the refusal of a stored account and the global cap of
//! `PublishLinkingBundle`, tests first (card PS-616, ADR 0025 sections 2.6.1
//! steps 6, 10 and 11 and 2.6.6; SL-T610 cases A8, A9, A12, A26, A30, A31, B5,
//! B6, the no-token half of A27 and ND4 of the producer).
//!
//! Every bundle is signed by a real `TemporaryIdentity`; a forgery splices the
//! real signature of a second identity. A token is counted by what the node
//! answers: a publish that reaches step 7 answers `INVALID` after the rate and
//! one that does not find a token answers `QUOTA_EXCEEDED` before it, so
//! `assert_tokens_left` tells exactly how many were spent.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{
    intro_node::{IntroNode, denied},
    linking::{
        BUNDLE_SIGNATURE_AT, CREATED_AT_WINDOW_MS, Invitation, LIFETIME_MS, VERSION_AT, advance_ms,
        assert_nothing_bound, assert_tokens_left, blobs_of, close, deliver_blob, fetch, now_ms,
        publish_as, publish_from, read, read_challenge, read_with, spend_token, splice,
        store_identity_row, with_byte,
    },
    records::{Account, Device},
};
use pigeon_proto::mailbox_v1::{ErrorCode, Response, limits::LINKING_BUNDLE_BYTES};

fn invalid() -> Response {
    Response::Error(ErrorCode::Invalid)
}

fn quota() -> Response {
    Response::Error(ErrorCode::QuotaExceeded)
}

/// The prefix the helpers use by default.
const PREFIX: u32 = 7;

/// A real bundle with the bundle signature of another identity: the victim and
/// the forged bytes. `DENIED` at step 12, after the three keys were checked.
fn forged(node: &IntroNode) -> (Invitation, [u8; LINKING_BUNDLE_BYTES]) {
    let victim = Invitation::now(node);
    let other = Invitation::now(node);
    let bytes = splice(victim.bytes(), other.bytes(), BUNDLE_SIGNATURE_AT);
    (victim, bytes)
}

// --- the publish rate (step 6): A30, A12, B6 ---

#[test]
fn the_sixth_publish_of_a_burst_is_quota_exceeded_and_binds_nothing() {
    // A30: five tokens at once (ADR 0025 section 2.6.6, LV2), then the answer
    // of step 6 even for a bundle that would be accepted.
    let node = IntroNode::new(&[]);
    for _ in 0..5 {
        assert_eq!(spend_token(&node, PREFIX), invalid());
    }
    let honest = Invitation::now(&node);
    assert_eq!(publish_as(&node, PREFIX, honest.bytes()), quota());
    assert_nothing_bound(&node, &honest);
}

#[test]
fn a_refusal_at_step_7_and_at_step_12_each_spend_one_token_and_a_success_spends_one() {
    // A30: whatever the later steps answer, one token is spent at step 6.
    let node = IntroNode::new(&[]);
    assert_eq!(spend_token(&node, PREFIX), invalid());
    for _ in 0..2 {
        let (_, bytes) = forged(&node);
        assert_eq!(publish_as(&node, PREFIX, &bytes), denied());
    }
    let honest = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, PREFIX, honest.bytes()),
        Response::PublishLinkingBundle
    );
    // Four of five are gone.
    assert_tokens_left(&node, PREFIX, 1);
}

#[test]
fn a_refusal_at_steps_one_to_five_spends_no_token() {
    // A30: size and structure (steps 2 and 3), time (4) and requester (5) come
    // before the rate. Six of each, more than the burst; all five tokens stay.
    let node = IntroNode::new(&[]);
    for _ in 0..6 {
        let invitation = Invitation::now(&node);
        let wrong_version = with_byte(invitation.bytes(), VERSION_AT, 0x02);
        assert_eq!(publish_as(&node, PREFIX, &wrong_version), invalid());
    }
    for _ in 0..6 {
        let now = now_ms(&node);
        let late = Invitation::at(node.clock.as_ref(), now + CREATED_AT_WINDOW_MS + 1);
        assert_eq!(
            publish_as(&node, PREFIX, late.bytes()),
            Response::TimestampRefused { node_time_ms: now }
        );
    }
    for _ in 0..6 {
        let invitation = Invitation::now(&node);
        assert_eq!(publish_from(&node, None, invitation.bytes()), denied());
    }
    assert_tokens_left(&node, PREFIX, 5);
}

#[test]
fn a_retry_with_an_empty_bucket_is_quota_exceeded_not_applied() {
    // A12: step 6 comes before step 9.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, PREFIX, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    for _ in 0..4 {
        assert_eq!(spend_token(&node, PREFIX), invalid());
    }
    assert_eq!(publish_as(&node, PREFIX, invitation.bytes()), quota());
    // The binding is still the one of the first publish.
    assert_eq!(blobs_of(&read(&node, &invitation)), 0);
}

#[test]
fn a_byte_identical_retry_spends_a_token() {
    // A10 and A12: the retry is answered as applied and costs one token.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, PREFIX, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        publish_as(&node, PREFIX, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert_tokens_left(&node, PREFIX, 3);
}

#[test]
fn one_token_returns_after_360_seconds_and_not_before() {
    // B6: 5 at t0, the sixth refused; t0 + 359 999 ms still refused; t0 +
    // 360 000 ms one passes.
    let node = IntroNode::new(&[]);
    for _ in 0..5 {
        assert_eq!(spend_token(&node, PREFIX), invalid());
    }
    assert_eq!(spend_token(&node, PREFIX), quota());
    advance_ms(&node, 359_999);
    assert_eq!(spend_token(&node, PREFIX), quota());
    advance_ms(&node, 1);
    assert_eq!(spend_token(&node, PREFIX), invalid());
    assert_eq!(spend_token(&node, PREFIX), quota());
}

#[test]
fn another_prefix_has_its_own_publish_tokens() {
    let node = IntroNode::new(&[]);
    for _ in 0..5 {
        assert_eq!(spend_token(&node, PREFIX), invalid());
    }
    assert_eq!(spend_token(&node, PREFIX), quota());
    assert_tokens_left(&node, PREFIX + 1, 5);
}

#[test]
fn the_publish_rate_follows_the_two_settings() {
    // B7 at the node: 2 per hour with a burst of 2 is one token per 30 minutes.
    let node = IntroNode::new(&[
        "--linking-publish-per-hour",
        "2",
        "--linking-publish-burst",
        "2",
    ]);
    assert_eq!(spend_token(&node, PREFIX), invalid());
    assert_eq!(spend_token(&node, PREFIX), invalid());
    assert_eq!(spend_token(&node, PREFIX), quota());
    advance_ms(&node, 1_800_000 - 1);
    assert_eq!(spend_token(&node, PREFIX), quota());
    advance_ms(&node, 1);
    assert_eq!(spend_token(&node, PREFIX), invalid());
}

// --- the stored account (step 10): A8, A9, A26, ND4 ---

#[test]
fn a_bundle_whose_account_has_a_stored_identity_doc_is_denied_and_binds_nothing() {
    // A8: the bundle is real; the derived account has a stored `IdentityDoc`
    // (ADR 0025 section 2.6.1 step 10). One token is spent.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    store_identity_row(&node, &invitation.temporary_id());
    assert_eq!(publish_as(&node, PREFIX, invitation.bytes()), denied());
    assert_nothing_bound(&node, &invitation);
    assert_tokens_left(&node, PREFIX, 4);
}

#[test]
fn the_stored_account_is_refused_again_after_the_bucket_refills() {
    // The refusal is not a one-off: the row stays, the answer stays.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    store_identity_row(&node, &invitation.temporary_id());
    for _ in 0..3 {
        assert_eq!(publish_as(&node, PREFIX, invitation.bytes()), denied());
    }
    assert_nothing_bound(&node, &invitation);
}

#[test]
fn a_stored_account_is_denied_before_the_prefix_cap_is_looked_at() {
    // A9: step 10 comes before step 11. The prefix holds two live bundles; the
    // stored account is `DENIED`, not `QUOTA_EXCEEDED`.
    let node = IntroNode::new(&[]);
    for _ in 0..2 {
        let live = Invitation::now(&node);
        assert_eq!(
            publish_as(&node, PREFIX, live.bytes()),
            Response::PublishLinkingBundle
        );
    }
    let stored = Invitation::now(&node);
    store_identity_row(&node, &stored.temporary_id());
    assert_eq!(publish_as(&node, PREFIX, stored.bytes()), denied());
    // Control: a third bundle of a free account is the cap.
    let third = Invitation::now(&node);
    assert_eq!(publish_as(&node, PREFIX, third.bytes()), quota());
}

#[test]
fn a_stored_account_is_denied_before_the_global_cap_is_looked_at() {
    // A9, global half: the node is full, the stored account is still `DENIED`.
    let node = IntroNode::new(&["--intro-linking-reserve-bytes", "1048576"]);
    fill_to_the_global_cap(&node, 4);
    let stored = Invitation::now(&node);
    store_identity_row(&node, &stored.temporary_id());
    assert_eq!(publish_as(&node, 2_000, stored.bytes()), denied());
}

#[test]
fn custodian_queues_verify_only_under_their_custodian_key_after_accepted_publishes() {
    // A26: a real custodian and temporary bundles side by side. The binding of
    // a temporary queue never reaches the custodian's queue, and a temporary
    // key does not read it.
    let node = IntroNode::new(&[]);
    let (alice, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&alice, &device);
    assert_eq!(deliver_blob(&node, &alice.id()), Response::PutIntro);

    let temporary = Invitation::now(&node);
    let other = Invitation::now(&node);
    for invitation in [&temporary, &other] {
        assert_eq!(
            publish_as(&node, PREFIX, invitation.bytes()),
            Response::PublishLinkingBundle
        );
    }

    // The temporary key signs a read of Alice's queue: refused.
    let reader = libp2p::PeerId::random();
    let nonce = read_challenge(&node, &reader, &alice.id());
    let proof = temporary
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        read_with(&node, &reader, &alice.id(), *proof.as_bytes(), nonce),
        denied()
    );
    // Alice's device key still reads it.
    let nonce = read_challenge(&node, &reader, &alice.id());
    let proof = alice.intro_read_proof(&device, 1, &node.peer, &nonce);
    assert_eq!(
        blobs_of(&read_with(&node, &reader, &alice.id(), proof, nonce)),
        1
    );
}

#[test]
fn an_identity_doc_stored_while_a_bundle_is_live_keeps_the_binding_to_its_expiry() {
    // ND4 (producer ruling 2026-10-26): step 10 is a publish-time check. The
    // live bundle stays fetchable and its queue stays bound until the expiry; a
    // byte-identical retry is still answered as applied (step 9 before step
    // 10), and after the expiry the account is refused.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, PREFIX, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    store_identity_row(&node, &invitation.temporary_id());

    assert_eq!(blobs_of(&read(&node, &invitation)), 0);
    assert_eq!(
        publish_as(&node, PREFIX, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert_ne!(fetch(&node, &invitation.temporary_id()), denied());

    advance_ms(&node, LIFETIME_MS);
    assert_eq!(read(&node, &invitation), denied());
    let resigned = invitation.resigned_at(now_ms(&node));
    assert_eq!(publish_as(&node, PREFIX, &resigned), denied());
    assert_nothing_bound(&node, &invitation);
}

// --- the global cap (step 11): A31, B5 ---

/// `live` accepted bundles from distinct prefixes, two for each, as the cap of
/// a prefix allows. The prefixes start at 1 000 so the helpers' own prefix
/// stays free.
fn fill_to_the_global_cap(node: &IntroNode, live: usize) {
    for index in 0..live {
        let prefix = 1_000 + u32::try_from(index / 2).unwrap();
        let invitation = Invitation::now(node);
        assert_eq!(
            publish_as(node, prefix, invitation.bytes()),
            Response::PublishLinkingBundle,
            "live bundle {} of {live}",
            index + 1
        );
    }
}

#[test]
fn the_default_reserve_admits_sixteen_live_bundles_and_refuses_the_seventeenth() {
    // B5 and A31: a 1 GiB quota gives a 4 MiB reserve, 16 bundles. The
    // seventeenth carries a bad signature: it is `QUOTA_EXCEEDED`, which proves
    // the cap is read before any signature (step 11 before step 12).
    let node = IntroNode::new(&[]);
    fill_to_the_global_cap(&node, 16);
    let (_, bad) = forged(&node);
    assert_eq!(publish_as(&node, 2_000, &bad), quota());
    let honest = Invitation::now(&node);
    assert_eq!(publish_as(&node, 2_000, honest.bytes()), quota());
    assert_nothing_bound(&node, &honest);
    // An expiry frees a place for the next publish.
    advance_ms(&node, LIFETIME_MS);
    let later = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, 2_000, later.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_close_frees_a_global_place() {
    let node = IntroNode::new(&["--intro-linking-reserve-bytes", "1048576"]);
    let first = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, 500, first.bytes()),
        Response::PublishLinkingBundle
    );
    fill_to_the_global_cap(&node, 3);
    let full = Invitation::now(&node);
    assert_eq!(publish_as(&node, 2_000, full.bytes()), quota());
    assert_eq!(close(&node, &first), Response::CloseLinking);
    assert_eq!(
        publish_as(&node, 2_000, full.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn the_floor_reserve_admits_four_live_bundles() {
    // B5: 1 MiB is 4 provisionings of 256 KiB.
    let node = IntroNode::new(&["--intro-linking-reserve-bytes", "1048576"]);
    fill_to_the_global_cap(&node, 4);
    let (_, fifth) = forged(&node);
    assert_eq!(publish_as(&node, 2_000, &fifth), quota());
}

#[test]
fn a_reserve_one_byte_short_of_five_places_admits_four() {
    // B5: floor, not ceiling: 1 MiB + 262 143 bytes.
    let node = IntroNode::new(&["--intro-linking-reserve-bytes", "1310719"]);
    fill_to_the_global_cap(&node, 4);
    let fifth = Invitation::now(&node);
    assert_eq!(publish_as(&node, 2_000, fifth.bytes()), quota());
}

#[test]
fn a_reserve_of_exactly_five_places_admits_five() {
    // B5: 1 MiB + 262 144 bytes.
    let node = IntroNode::new(&["--intro-linking-reserve-bytes", "1310720"]);
    fill_to_the_global_cap(&node, 5);
    let sixth = Invitation::now(&node);
    assert_eq!(publish_as(&node, 2_000, sixth.bytes()), quota());
}

#[test]
fn a_retry_at_the_global_cap_is_applied_and_counts_once() {
    // Step 9 comes before step 11: a byte-identical retry changes no count and
    // is not refused for a full node.
    let node = IntroNode::new(&["--intro-linking-reserve-bytes", "1048576"]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, 500, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    fill_to_the_global_cap(&node, 3);
    assert_eq!(
        publish_as(&node, 500, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    let another = Invitation::now(&node);
    assert_eq!(publish_as(&node, 2_000, another.bytes()), quota());
}
