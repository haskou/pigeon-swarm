// SPDX-License-Identifier: AGPL-3.0-only
//! The limits of `PublishLinkingBundle`: the publish rate and its settings, the refusal of a
//! stored account, the global cap, the service built by hand and the earmark of the linking
//! reserve.
//!
//! Sections, in order: `limits`, `service_limits`, `settings`, `earmark`.

use super::{invalid, quota};
use crate::common;

use clap::Parser as _;
use common::{
    intro_node::{IntroNode, denied},
    linking::{
        BUNDLE_SIGNATURE_AT, CREATED_AT_WINDOW_MS, IDENTITY_AT, Invitation, LIFETIME_MS,
        NON_CANONICAL_POINT, NoStoredAccounts, ROOMY_RATE, VERSION_AT, advance_ms,
        assert_nothing_bound, assert_tokens_left, blobs_of, close, deliver_blob, deliver_from,
        fetch, linking_service, linking_service_in, now_ms, publish_as, publish_from,
        published_from, read, read_challenge, read_with, spend_token, splice, store_identity_row,
        with_byte, with_curve_point,
    },
    records::{Account, Device},
};
use pigeon_node::{
    config::Config,
    connection_gate::{SourceKeys, SourcePrefix},
    linking::{
        LinkingLimits, LinkingMode, LinkingService, PublishOutcome, PublishRate, StoredAccounts,
        StoredAccountsError,
    },
};
use pigeon_proto::mailbox_v1::{
    LinkingBundleBytes, Response,
    limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES},
};
use std::sync::Arc;

// ----------------------------------------------------------------------
// Section `limits`
//
// The publish rate, the refusal of a stored account and the global cap of
// `PublishLinkingBundle` (ADR 0025 sections 2.6.1 steps 6, 10 and 11 and
// 2.6.6).
//
// Every bundle is signed by a real `TemporaryIdentity`; a forgery splices the
// real signature of a second identity. A token is counted by what the node
// answers: a publish that reaches step 7 answers `INVALID` after the rate and
// one that does not find a token answers `QUOTA_EXCEEDED` before it, so
// `assert_tokens_left` tells exactly how many were spent.
// ----------------------------------------------------------------------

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
    assert_eq!(
        deliver_blob(&node, &alice.account_id_bytes()),
        Response::PutIntro
    );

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
    let nonce = read_challenge(&node, &reader, &alice.account_id_bytes());
    let proof = temporary
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        read_with(
            &node,
            &reader,
            &alice.account_id_bytes(),
            *proof.as_bytes(),
            nonce
        ),
        denied()
    );
    // Alice's device key still reads it.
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

#[test]
fn an_identity_doc_stored_while_a_bundle_is_live_keeps_the_binding_to_its_expiry() {
    // ND4 (ADR 0025 section 2.6.1): step 10 is a publish-time check. The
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

// ----------------------------------------------------------------------
// Section `service_limits`
//
// The limits of `LinkingService` that need a service built by hand (ADR 0025
// section 2.6.6): the memory of the publish rate under an attacker with many
// prefixes (ND5: the tracked buckets never exceed the cap,
// and a bucket that is full again is dropped), a failing stored-account
// lookup (step 10 fails closed) and the global cap from the reserve (the
// largest reserve).
//
// The service is built by hand over the real intro queues of an [`IntroNode`]
// so a test can set the cap and read the number of tracked buckets; the
// request is the real wire type and the bundle a real one whose identity key
// was made non-canonical, which is refused at step 7: after the token is
// spent, before any lookup or signature, so 10 000 requests are cheap.
// ----------------------------------------------------------------------

/// The directory cannot answer.
struct FailingStoredAccounts;

impl StoredAccounts for FailingStoredAccounts {
    fn has_identity_doc(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, StoredAccountsError> {
        Err(StoredAccountsError)
    }
}

const CAP: usize = 512;

fn service(node: &IntroNode) -> LinkingService {
    service_over(node, Arc::new(NoStoredAccounts), 4 * 1024 * 1024)
}

fn service_over(
    node: &IntroNode,
    accounts: Arc<dyn StoredAccounts>,
    linking_reserve_bytes: u64,
) -> LinkingService {
    linking_service(
        node,
        accounts,
        LinkingLimits {
            publish_rate: PublishRate::default(),
            linking_reserve_bytes,
            max_tracked_prefixes: CAP,
        },
    )
}

/// A request that spends a token and is refused at step 7.
fn refused_at_key_forms(node: &IntroNode) -> LinkingBundleBytes {
    let invitation = Invitation::now(node);
    LinkingBundleBytes::new(with_curve_point(
        invitation.bytes(),
        IDENTITY_AT,
        NON_CANONICAL_POINT,
    ))
}

#[test]
fn ten_thousand_rotating_prefixes_never_grow_the_tracked_buckets_past_the_cap() {
    let node = IntroNode::new(&[]);
    let service = service(&node);
    let request = refused_at_key_forms(&node);
    for prefix in 0..10_000_u128 {
        // The /56 of an IPv6 attacker that changes it for every request: the
        // first CAP prefixes spend a token and are refused at step 7; every
        // later new prefix is refused at the rate, before any signature.
        let outcome = service.publish(
            &request,
            Some(SourceKeys::single_level(SourcePrefix::V6(prefix))),
        );
        let expected = if prefix < u128::try_from(CAP).unwrap() {
            PublishOutcome::Invalid
        } else {
            PublishOutcome::QuotaExceeded
        };
        assert_eq!(outcome, expected, "prefix {prefix}");
        assert!(
            service.tracked_publish_buckets() <= CAP,
            "{} buckets after {prefix}",
            service.tracked_publish_buckets()
        );
    }
    assert_eq!(service.tracked_publish_buckets(), CAP);
}

#[test]
fn a_bucket_that_is_full_again_is_not_tracked() {
    // B6: entry count 0 once the spent token is back.
    let node = IntroNode::new(&[]);
    let service = service(&node);
    let request = refused_at_key_forms(&node);
    assert_eq!(
        service.publish(
            &request,
            Some(SourceKeys::single_level(SourcePrefix::V4(7)))
        ),
        PublishOutcome::Invalid
    );
    assert_eq!(service.tracked_publish_buckets(), 1);
    node.clock
        .advance(std::time::Duration::from_millis(359_999));
    service.expire_due();
    assert_eq!(service.tracked_publish_buckets(), 1);
    node.clock.advance(std::time::Duration::from_millis(1));
    service.expire_due();
    assert_eq!(service.tracked_publish_buckets(), 0);
}

#[test]
fn a_refusal_before_the_rate_tracks_no_bucket() {
    // Steps 2 to 5 spend no token, so they cost the node no memory either.
    let node = IntroNode::new(&[]);
    let service = service(&node);
    let invitation = Invitation::now(&node);
    let wrong_version = {
        let mut bytes = *invitation.bytes();
        bytes[0] = 0x02;
        LinkingBundleBytes::new(bytes)
    };
    for prefix in 0..100_u128 {
        assert_eq!(
            service.publish(
                &wrong_version,
                Some(SourceKeys::single_level(SourcePrefix::V6(prefix)))
            ),
            PublishOutcome::Invalid
        );
    }
    assert_eq!(
        service.publish(&LinkingBundleBytes::new(*invitation.bytes()), None),
        PublishOutcome::Denied
    );
    assert_eq!(service.tracked_publish_buckets(), 0);
}

#[test]
fn a_failing_stored_account_lookup_is_denied_binds_nothing_and_spends_a_token() {
    // Step 10 fails closed: a lookup that cannot answer is not "no account".
    let node = IntroNode::new(&[]);
    let service = service_over(&node, Arc::new(FailingStoredAccounts), 4 * 1024 * 1024);
    let invitation = Invitation::now(&node);
    let request = LinkingBundleBytes::new(*invitation.bytes());
    assert_eq!(
        service.publish(
            &request,
            Some(SourceKeys::single_level(SourcePrefix::V4(7)))
        ),
        PublishOutcome::Denied
    );
    assert_eq!(service.tracked_publish_buckets(), 1, "the token was spent");
    assert!(service.fetch(&invitation.temporary_id()).is_none());
}

#[test]
fn the_largest_reserve_gives_a_cap_without_overflow() {
    // B5: `u64::MAX` bytes of reserve is a cap, not a panic or a wrap.
    assert_eq!(
        LinkingLimits {
            publish_rate: PublishRate::default(),
            linking_reserve_bytes: u64::MAX,
            max_tracked_prefixes: 1,
        }
        .live_cap(),
        usize::try_from(u64::MAX / 262_144).unwrap_or(usize::MAX)
    );
}

#[test]
fn the_cap_is_the_reserve_divided_by_a_provisioning_rounded_down() {
    let cap = |linking_reserve_bytes| {
        LinkingLimits {
            publish_rate: PublishRate::default(),
            linking_reserve_bytes,
            max_tracked_prefixes: 1,
        }
        .live_cap()
    };
    assert_eq!(cap(4 * 1024 * 1024), 16);
    assert_eq!(cap(1024 * 1024), 4);
    assert_eq!(cap(1024 * 1024 + 262_143), 4);
    assert_eq!(cap(1024 * 1024 + 262_144), 5);
    assert_eq!(cap(262_143), 0);
}

#[test]
fn a_private_node_spends_no_token_and_tracks_no_prefix() {
    // A27, ND1: the private-mode handler answers `DENIED` before the rate, so a
    // requester spends nothing and the node keeps nothing.
    let node = IntroNode::new(&[]);
    let service = linking_service_in(
        &node,
        LinkingMode::Private,
        Arc::new(NoStoredAccounts),
        LinkingLimits {
            publish_rate: PublishRate::default(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: CAP,
        },
    );
    let honest = Invitation::now(&node);
    let honest_request = LinkingBundleBytes::new(*honest.bytes());
    let refused_later = refused_at_key_forms(&node);
    for prefix in 0..20_u128 {
        let source = Some(SourceKeys::single_level(SourcePrefix::V6(prefix % 2)));
        for request in [&honest_request, &refused_later] {
            assert_eq!(service.publish(request, source), PublishOutcome::Denied);
        }
    }
    assert_eq!(service.tracked_publish_buckets(), 0);
    assert!(service.fetch(&honest.temporary_id()).is_none());
}

// ----------------------------------------------------------------------
// Section `settings`
//
// The two settings of the publish rate of `PublishLinkingBundle` (ADR 0025
// section 2.6.6): `--linking-publish-per-hour` 1 to
// 60 and `--linking-publish-burst` 1 to 20, the burst at most the hourly rate,
// an unknown flag refused. A value out of range is refused by
// [`Config::validate`], which the binary calls before it opens anything (the
// binary itself is run in `startup.rs`).
// ----------------------------------------------------------------------

/// The configuration of `flags` after the minimal valid command line.
fn parse(flags: &[&str]) -> Result<Config, clap::Error> {
    let mut args = vec!["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    args.extend_from_slice(flags);
    Config::try_parse_from(args)
}

/// `Ok` when the flags parse and validate, the refusal text otherwise.
fn check(flags: &[&str]) -> Result<(), String> {
    let config = parse(flags).map_err(|error| error.to_string())?;
    config.validate()
}

#[test]
fn the_defaults_are_ten_per_hour_with_a_burst_of_five() {
    let config = parse(&[]).unwrap();
    config.validate().unwrap();
    let rate = config.linking_publish_rate().unwrap();
    assert_eq!((rate.per_hour(), rate.burst()), (10, 5));
}

#[test]
fn the_hourly_rate_is_refused_at_zero_and_above_sixty() {
    for (value, accepted) in [("0", false), ("1", true), ("60", true), ("61", false)] {
        let result = check(&[
            "--linking-publish-per-hour",
            value,
            "--linking-publish-burst",
            "1",
        ]);
        assert_eq!(result.is_ok(), accepted, "per hour {value}: {result:?}");
        if let Err(message) = result {
            assert!(message.contains("--linking-publish-per-hour"), "{message}");
        }
    }
}

#[test]
fn the_burst_is_refused_at_zero_and_above_twenty() {
    for (value, accepted) in [("0", false), ("1", true), ("20", true), ("21", false)] {
        let result = check(&[
            "--linking-publish-per-hour",
            "60",
            "--linking-publish-burst",
            value,
        ]);
        assert_eq!(result.is_ok(), accepted, "burst {value}: {result:?}");
        if let Err(message) = result {
            assert!(message.contains("--linking-publish-burst"), "{message}");
        }
    }
}

#[test]
fn the_burst_may_equal_the_hourly_rate_and_not_exceed_it() {
    assert_eq!(
        check(&[
            "--linking-publish-per-hour",
            "7",
            "--linking-publish-burst",
            "7"
        ]),
        Ok(())
    );
    let message = check(&[
        "--linking-publish-per-hour",
        "7",
        "--linking-publish-burst",
        "8",
    ])
    .unwrap_err();
    assert!(message.contains("--linking-publish-burst"), "{message}");
}

#[test]
fn a_default_burst_above_a_lowered_hourly_rate_is_refused() {
    // The burst keeps its default of 5: an hourly rate of 4 leaves it above.
    let message = check(&["--linking-publish-per-hour", "4"]).unwrap_err();
    assert!(message.contains("--linking-publish-burst"), "{message}");
}

#[test]
fn a_value_that_is_not_a_number_is_refused() {
    for value in ["", "ten", "-1", "1.5", "99999999999999999999"] {
        assert!(
            parse(&["--linking-publish-per-hour", value]).is_err(),
            "per hour {value:?}"
        );
        assert!(
            parse(&["--linking-publish-burst", value]).is_err(),
            "burst {value:?}"
        );
    }
}

#[test]
fn an_unknown_linking_flag_is_refused() {
    for flag in [
        "--linking-publish-per-day",
        "--linking-publish-rate",
        "--linking-max-live",
        "--linking-publish-bursts",
    ] {
        let error = parse(&[flag, "5"]).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::UnknownArgument,
            "{flag}"
        );
    }
}

// ----------------------------------------------------------------------
// Section `earmark`
//
// The earmark of the linking reserve against a real node (ADR 0025 R8 and
// section 2.10, ADR 0021 section 2.7 and 2.14).
//
// Every live invitation holds 256 KiB of the linking reserve for its
// provisioning. Four source prefixes that publish invitations of their own and
// write their whole share of blobs into them can therefore not make an
// admitted invitation fail at `PutIntro` after the user typed the password,
// and an invitation the reserve cannot hold is refused at publish with
// `QUOTA_EXCEEDED`, long before any password.
//
// The counts in these tests are chosen so that the **count** of live
// invitations (the cap of ADR 0025 section 2.6.6) never refuses anything: only
// the earmark can. A node that counts invitations and does not earmark fails
// every test here.
// ----------------------------------------------------------------------

/// One provisioning: a message padded to the 256 KiB bucket (ADR 0025 LV8).
const PROVISIONING_BYTES: usize = 256 * 1024;

/// The default 1 GiB quota gives a 4 MiB reserve, a 1 MiB share per prefix and
/// a 1 MiB cap per queue, of which one prefix may hold a quarter.
const SHARE_BLOBS: usize = 4;

/// The four prefixes that fill the reserve with queues of their own.
const ATTACKERS: [u32; 4] = [100, 101, 102, 103];

/// The prefix the user's existing device writes from.
const EXISTING_DEVICE: u32 = 21;

/// The prefix the user's new device publishes from.
const NEW_DEVICE: u32 = 20;

fn blob() -> Vec<u8> {
    vec![0xA5; PROVISIONING_BYTES]
}

/// One invitation per attacker prefix, then each attacker prefix writes one
/// 256 KiB blob into every one of the four invitations, so that each prefix
/// holds its whole 1 MiB share and each queue its whole 1 MiB cap (a prefix
/// holds at most 1/4 of a queue, so it cannot fill an invitation of its own).
/// Returns the invitations and the number of blobs stored.
fn four_prefixes_fill_their_share(node: &IntroNode) -> (Vec<Invitation>, usize) {
    let invitations: Vec<Invitation> = ATTACKERS
        .iter()
        .map(|prefix| published_from(node, *prefix))
        .collect();
    let mut stored = 0;
    for prefix in ATTACKERS {
        for invitation in &invitations {
            if deliver_from(node, &invitation.temporary_id(), prefix, blob()) == Response::PutIntro
            {
                stored += 1;
            }
        }
    }
    (invitations, stored)
}

#[test]
fn four_prefixes_filling_their_share_cannot_make_an_admitted_provisioning_fail() {
    let node = IntroNode::new(&ROOMY_RATE);
    // The user's invitation is admitted first and holds its 256 KiB.
    let user = published_from(&node, NEW_DEVICE);

    let (_, stored) = four_prefixes_fill_their_share(&node);

    // The reserve (16 blobs) minus the user's earmark (1 blob).
    assert_eq!(stored, 15, "the attackers take everything but the earmark");
    assert_eq!(
        deliver_from(&node, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro,
        "the provisioning of the user still fits after the password"
    );
    assert_eq!(blobs_of(&read(&node, &user)), 1);
}

#[test]
fn an_invitation_the_reserve_cannot_hold_is_refused_at_publish() {
    let node = IntroNode::new(&ROOMY_RATE);
    let (attackers, stored) = four_prefixes_fill_their_share(&node);
    assert_eq!(stored, 16, "the four shares are the whole 4 MiB reserve");

    // Four live invitations of sixteen: only the earmark can refuse this one.
    let user = Invitation::now(&node);
    assert_eq!(publish_as(&node, NEW_DEVICE, user.bytes()), quota());
    assert_nothing_bound(&node, &user);

    // A close gives 1 MiB back and the same bytes are admitted.
    assert_eq!(close(&node, &attackers[0]), Response::CloseLinking);
    assert_eq!(
        publish_as(&node, NEW_DEVICE, user.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        deliver_from(&node, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro
    );
}

#[test]
fn the_end_of_a_grace_gives_the_earmark_and_the_blobs_back() {
    let node = IntroNode::new(&ROOMY_RATE);
    let (_, stored) = four_prefixes_fill_their_share(&node);
    assert_eq!(stored, 16);
    let refused = Invitation::now(&node);
    assert_eq!(publish_as(&node, NEW_DEVICE, refused.bytes()), quota());

    advance_ms(&node, LIFETIME_MS);

    let user = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, NEW_DEVICE, user.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        deliver_from(&node, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro
    );
}

#[test]
fn a_refused_invitation_holds_no_earmark() {
    // Reserve 1 MiB: one attacker queue holds all of it. The refused invitation
    // must not leave an earmark behind that the close of the attacker does not
    // return.
    let node = IntroNode::new(&[
        "--intro-linking-reserve-bytes",
        "1048576",
        "--linking-publish-per-hour",
        "60",
        "--linking-publish-burst",
        "20",
    ]);
    let attacker = published_from(&node, ATTACKERS[0]);
    // Four prefixes, a quarter of the queue each, fill the 1 MiB of the queue.
    for prefix in &ATTACKERS[..SHARE_BLOBS] {
        assert_eq!(
            deliver_from(&node, &attacker.temporary_id(), *prefix, blob()),
            Response::PutIntro
        );
    }
    for prefix in 30..34 {
        let refused = Invitation::now(&node);
        assert_eq!(publish_as(&node, prefix, refused.bytes()), quota());
    }
    assert_eq!(close(&node, &attacker), Response::CloseLinking);

    // The whole reserve is free again: four invitations fit, not three.
    for prefix in 40..44 {
        published_from(&node, prefix);
    }
    let fifth = Invitation::now(&node);
    assert_eq!(publish_as(&node, 50, fifth.bytes()), quota());
}

#[test]
fn a_byte_identical_retry_at_a_full_reserve_is_still_applied() {
    // Step 9 comes before the earmark check: a retry changes nothing.
    let node = IntroNode::new(&ROOMY_RATE);
    let user = published_from(&node, NEW_DEVICE);
    let (_, stored) = four_prefixes_fill_their_share(&node);
    assert_eq!(stored, 15);
    assert_eq!(
        publish_as(&node, NEW_DEVICE, user.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(blobs_of(&read(&node, &user)), 0);
}

#[test]
fn a_restart_starts_without_earmarks() {
    // The earmark is memory only: the restart deletes every linking row and the
    // new service holds no invitation, so it holds no part of the reserve.
    let first = IntroNode::new(&ROOMY_RATE);
    let user = published_from(&first, NEW_DEVICE);
    assert_eq!(
        deliver_from(&first, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro
    );
    published_from(&first, ATTACKERS[0]);
    assert_eq!(
        first.intro.linking_committed_bytes(),
        2 * PROVISIONING_BYTES as u64,
        "the stored provisioning fills one earmark, the other invitation holds one"
    );

    let second = IntroNode::in_dir(first.into_data_dir(), &ROOMY_RATE);

    assert_eq!(second.intro.linking_committed_bytes(), 0);
}
