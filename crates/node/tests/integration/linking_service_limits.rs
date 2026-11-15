// SPDX-License-Identifier: AGPL-3.0-only
//! The limits of `LinkingService` that need a service built by hand (card
//! PS-616, ADR 0025 section 2.6.6): the memory of the publish rate under an
//! attacker with many prefixes (ND5 of the producer: the tracked buckets never
//! exceed the cap, and a bucket that is full again is dropped), a failing
//! stored-account lookup (step 10 fails closed) and the global cap from the
//! reserve (SL-T610 B5, the largest reserve).
//!
//! The service is built by hand over the real intro queues of an [`IntroNode`]
//! so a test can set the cap and read the number of tracked buckets; the
//! request is the real wire type and the bundle a real one whose identity key
//! was made non-canonical, which is refused at step 7: after the token is
//! spent, before any lookup or signature, so 10 000 requests are cheap.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::sync::Arc;

use common::{
    intro_node::IntroNode,
    linking::{
        IDENTITY_AT, Invitation, NON_CANONICAL_POINT, NoStoredAccounts, linking_service,
        linking_service_in, with_curve_point,
    },
};
use pigeon_node::{
    connection_gate::SourcePrefix,
    linking::{
        LinkingLimits, LinkingMode, LinkingService, PublishOutcome, PublishRate, StoredAccounts,
        StoredAccountsError,
    },
};
use pigeon_proto::mailbox_v1::{LinkingBundleBytes, limits::ACCOUNT_ID_BYTES};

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
        let outcome = service.publish(&request, Some(SourcePrefix::V6(prefix)));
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
        service.publish(&request, Some(SourcePrefix::V4(7))),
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
            service.publish(&wrong_version, Some(SourcePrefix::V6(prefix))),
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
        service.publish(&request, Some(SourcePrefix::V4(7))),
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
        let source = Some(SourcePrefix::V6(prefix % 2));
        for request in [&honest_request, &refused_later] {
            assert_eq!(service.publish(request, source), PublishOutcome::Denied);
        }
    }
    assert_eq!(service.tracked_publish_buckets(), 0);
    assert!(service.fetch(&honest.temporary_id()).is_none());
}
