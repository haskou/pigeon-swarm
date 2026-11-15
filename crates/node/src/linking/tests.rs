// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the live-bundle registry and of the mode (ADR 0025 §2.6.3,
//! §2.6.4, §2.6.6 and §2.14). Every bundle is signed by a real
//! [`TemporaryIdentity`]: no stub, no hand-made signature.

use pigeon_crypto::identity_records::linking_bundle::{
    temporary::{TemporaryIdentity, sign_linking_bundle},
    verified::VerifiedLinkingBundle,
};
use pigeon_platform::clock::ManualClock;

use super::{
    LinkingMode,
    limits::{INVITATION_WINDOW_MS, LIVE_LIFETIME_MS},
    registry::{AccountKey, Commit, Duplicate, Registry},
};
use crate::connection_gate::SourcePrefix;

/// The node's test clock: 1 800 000 000 s since the Unix epoch.
const START_MS: u64 = 1_800_000_000_000;

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(1_800_000_000)
}

fn identity(clock: &ManualClock) -> TemporaryIdentity {
    TemporaryIdentity::generate(clock).unwrap()
}

fn bundle(identity: &TemporaryIdentity, created_at_ms: u64) -> VerifiedLinkingBundle {
    sign_linking_bundle(identity, created_at_ms).unwrap()
}

const PREFIX: SourcePrefix = SourcePrefix::V4(7);

/// A global cap that these tests do not reach.
const ROOMY: usize = 1_000;

fn registry() -> Registry {
    Registry::new(ROOMY)
}

#[test]
fn a_prefix_holds_two_live_bundles_and_refuses_a_third() {
    let clock = clock();
    let mut registry = registry();
    for _ in 0..2 {
        let account = bundle(&identity(&clock), START_MS);
        assert!(matches!(
            registry.commit(account, START_MS, PREFIX),
            Commit::Inserted
        ));
    }
    assert!(registry.at_prefix_cap(&PREFIX));
    let third = bundle(&identity(&clock), START_MS);
    assert_eq!(
        registry.commit(third, START_MS, PREFIX),
        Commit::QuotaExceeded
    );
    assert_eq!(registry.prefix_live(&PREFIX), 2);
    assert_eq!(registry.live_count(), 2);
}

#[test]
fn another_prefix_is_not_charged_for_a_full_one() {
    let clock = clock();
    let mut registry = registry();
    for _ in 0..2 {
        let account = bundle(&identity(&clock), START_MS);
        assert!(matches!(
            registry.commit(account, START_MS, PREFIX),
            Commit::Inserted
        ));
    }
    let other = bundle(&identity(&clock), START_MS);
    assert!(matches!(
        registry.commit(other, START_MS, SourcePrefix::V6(9)),
        Commit::Inserted
    ));
}

#[test]
fn the_same_bytes_again_are_applied_and_keep_the_original_lifetime() {
    let clock = clock();
    let mut registry = registry();
    let original = bundle(&identity(&clock), START_MS);
    let temporary_id = *original.temporary_id().as_bytes();
    assert!(matches!(
        registry.commit(original.clone(), START_MS, PREFIX),
        Commit::Inserted
    ));
    // 100 s later the retry changes nothing: no second entry, no new time.
    let retry_at = START_MS + 100_000;
    assert_eq!(
        registry.duplicate(&temporary_id, original.as_bytes()),
        Duplicate::SameBytes
    );
    assert_eq!(registry.commit(original, retry_at, PREFIX), Commit::Applied);
    assert_eq!(registry.live_count(), 1);
    assert!(registry.get(&temporary_id).is_some());
    // The lifetime still ends 180 s after the first publish.
    assert_eq!(
        registry.take_expired(START_MS + LIVE_LIFETIME_MS - 1),
        Vec::<AccountKey>::new()
    );
    assert_eq!(
        registry.take_expired(START_MS + LIVE_LIFETIME_MS),
        vec![temporary_id]
    );
}

#[test]
fn other_bytes_for_a_live_account_are_denied_and_the_original_stays() {
    let clock = clock();
    let same_identity = identity(&clock);
    let mut registry = registry();
    let original = bundle(&same_identity, START_MS);
    let temporary_id = *original.temporary_id().as_bytes();
    assert!(matches!(
        registry.commit(original.clone(), START_MS, PREFIX),
        Commit::Inserted
    ));
    let other = bundle(&same_identity, START_MS + 1);
    assert_eq!(
        registry.duplicate(&temporary_id, other.as_bytes()),
        Duplicate::OtherBytes
    );
    assert_eq!(registry.commit(other, START_MS, PREFIX), Commit::Denied);
    let served = registry
        .fetchable(&temporary_id, START_MS)
        .expect("the original bundle is still served");
    assert_eq!(served.as_bytes(), original.as_bytes());
    assert_eq!(registry.prefix_live(&PREFIX), 1);
}

#[test]
fn a_bundle_is_fetchable_until_the_invitation_window_closes() {
    let clock = clock();
    let mut registry = registry();
    let original = bundle(&identity(&clock), START_MS);
    let temporary_id = *original.temporary_id().as_bytes();
    assert!(matches!(
        registry.commit(original, START_MS, PREFIX),
        Commit::Inserted
    ));
    assert!(
        registry
            .fetchable(&temporary_id, START_MS + INVITATION_WINDOW_MS - 1)
            .is_some()
    );
    assert!(
        registry
            .fetchable(&temporary_id, START_MS + INVITATION_WINDOW_MS)
            .is_none()
    );
    // The entry itself lives through the grace: the queue stays bound.
    assert_eq!(registry.live_count(), 1);
}

#[test]
fn the_grace_ends_the_invitation_and_gives_the_prefix_slot_back() {
    let clock = clock();
    let mut registry = registry();
    let original = bundle(&identity(&clock), START_MS);
    let temporary_id = *original.temporary_id().as_bytes();
    assert!(matches!(
        registry.commit(original, START_MS, PREFIX),
        Commit::Inserted
    ));
    assert_eq!(
        registry.take_expired(START_MS + LIVE_LIFETIME_MS - 1),
        Vec::<AccountKey>::new()
    );
    assert_eq!(registry.live_count(), 1);
    assert_eq!(registry.prefix_live(&PREFIX), 1);
    assert_eq!(
        registry.take_expired(START_MS + LIVE_LIFETIME_MS),
        vec![temporary_id]
    );
    assert_eq!(registry.live_count(), 0);
    assert_eq!(registry.prefix_live(&PREFIX), 0);
    // The slot is free again: a new invitation of the same prefix goes in.
    let next = bundle(&identity(&clock), START_MS);
    assert!(matches!(
        registry.commit(next, START_MS + LIVE_LIFETIME_MS, PREFIX),
        Commit::Inserted
    ));
}

#[test]
fn a_private_node_serves_no_linking_request() {
    assert!(LinkingMode::Public.serves());
    assert!(!LinkingMode::Private.serves());
}

// --- the global cap (ADR 0025 §2.6.1 step 11, §2.6.6; SL-T610 B5) ---

#[test]
fn a_node_holds_the_global_cap_and_refuses_one_more_from_a_free_prefix() {
    let clock = clock();
    let mut registry = Registry::new(3);
    for index in 0..3 {
        let account = bundle(&identity(&clock), START_MS);
        assert!(matches!(
            registry.commit(account, START_MS, SourcePrefix::V4(index)),
            Commit::Inserted
        ));
    }
    assert!(registry.at_global_cap());
    let fourth = bundle(&identity(&clock), START_MS);
    assert_eq!(
        registry.commit(fourth, START_MS, SourcePrefix::V4(99)),
        Commit::QuotaExceeded
    );
    assert_eq!(registry.live_count(), 3);
    assert_eq!(registry.prefix_live(&SourcePrefix::V4(99)), 0);
}

#[test]
fn one_below_the_global_cap_still_admits() {
    let clock = clock();
    let mut registry = Registry::new(3);
    for index in 0..2 {
        let account = bundle(&identity(&clock), START_MS);
        assert!(matches!(
            registry.commit(account, START_MS, SourcePrefix::V4(index)),
            Commit::Inserted
        ));
    }
    assert!(!registry.at_global_cap());
}

#[test]
fn a_byte_identical_retry_at_the_global_cap_is_applied() {
    // Step 9 comes before step 11.
    let clock = clock();
    let mut registry = Registry::new(1);
    let original = bundle(&identity(&clock), START_MS);
    assert!(matches!(
        registry.commit(original.clone(), START_MS, PREFIX),
        Commit::Inserted
    ));
    assert_eq!(
        registry.commit(original, START_MS, SourcePrefix::V4(8)),
        Commit::Applied
    );
    assert_eq!(registry.live_count(), 1);
}

#[test]
fn an_expired_invitation_is_a_global_place_again() {
    let clock = clock();
    let mut registry = Registry::new(1);
    let first = bundle(&identity(&clock), START_MS);
    assert!(matches!(
        registry.commit(first, START_MS, PREFIX),
        Commit::Inserted
    ));
    assert_eq!(registry.take_expired(START_MS + LIVE_LIFETIME_MS).len(), 1);
    let next = bundle(&identity(&clock), START_MS);
    assert!(matches!(
        registry.commit(next, START_MS + LIVE_LIFETIME_MS, PREFIX),
        Commit::Inserted
    ));
}

#[test]
fn a_cap_of_zero_admits_nothing() {
    let clock = clock();
    let mut registry = Registry::new(0);
    let account = bundle(&identity(&clock), START_MS);
    assert_eq!(
        registry.commit(account, START_MS, PREFIX),
        Commit::QuotaExceeded
    );
    assert_eq!(registry.live_count(), 0);
}
