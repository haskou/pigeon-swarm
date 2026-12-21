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
use crate::connection_gate::{Level, SourceKeys, SourcePrefix, native_source};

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

const PREFIX: SourceKeys = single(7);

/// The source of an IPv4 publisher `n`: one level, the base prefix.
const fn single(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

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
    assert!(registry.at_prefix_cap(PREFIX));
    let third = bundle(&identity(&clock), START_MS);
    assert_eq!(
        registry.commit(third, START_MS, PREFIX),
        Commit::QuotaExceeded
    );
    assert_eq!(registry.prefix_live(PREFIX), 2);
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
        registry.commit(
            other,
            START_MS,
            SourceKeys::single_level(SourcePrefix::V6(9))
        ),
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
    assert_eq!(registry.prefix_live(PREFIX), 1);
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
    assert_eq!(registry.prefix_live(PREFIX), 1);
    assert_eq!(
        registry.take_expired(START_MS + LIVE_LIFETIME_MS),
        vec![temporary_id]
    );
    assert_eq!(registry.live_count(), 0);
    assert_eq!(registry.prefix_live(PREFIX), 0);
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

// --- the global cap (ADR 0025 §2.6.1 step 11, §2.6.6) ---

#[test]
fn a_node_holds_the_global_cap_and_refuses_one_more_from_a_free_prefix() {
    let clock = clock();
    let mut registry = Registry::new(3);
    for index in 0..3 {
        let account = bundle(&identity(&clock), START_MS);
        assert!(matches!(
            registry.commit(account, START_MS, single(index)),
            Commit::Inserted
        ));
    }
    assert!(registry.at_global_cap());
    let fourth = bundle(&identity(&clock), START_MS);
    assert_eq!(
        registry.commit(fourth, START_MS, single(99)),
        Commit::QuotaExceeded
    );
    assert_eq!(registry.live_count(), 3);
    assert_eq!(registry.prefix_live(single(99)), 0);
}

#[test]
fn one_below_the_global_cap_still_admits() {
    let clock = clock();
    let mut registry = Registry::new(3);
    for index in 0..2 {
        let account = bundle(&identity(&clock), START_MS);
        assert!(matches!(
            registry.commit(account, START_MS, single(index)),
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
        registry.commit(original, START_MS, single(8)),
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

// --- the levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ---

/// The native IPv6 source in the `/56` number `subnet` of the `/48` number `site` of the
/// `/32` number `allocation`: a `/56` base, a `/48` and a `/32` key.
fn native(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0x0db8 + allocation, site, subnet)
}

/// How many of `sources` get a live bundle each, in order, and how many are refused.
fn publish_each(
    registry: &mut Registry,
    clock: &ManualClock,
    sources: &[SourceKeys],
) -> (usize, usize) {
    let mut admitted = 0;
    let mut refused = 0;
    for source in sources {
        let account = bundle(&identity(clock), START_MS);
        match registry.commit(account, START_MS, *source) {
            Commit::Inserted => admitted += 1,
            Commit::QuotaExceeded => refused += 1,
            Commit::Applied | Commit::Denied => panic!("a fresh bundle is neither"),
        }
    }
    (admitted, refused)
}

#[test]
fn forty_base_prefixes_of_one_site_hold_two_live_bundles_and_another_site_is_served() {
    let clock = clock();
    let mut registry = registry();
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // Each /56 holds none, far below its 2: only the /48 refuses, after two of the forty.
    assert_eq!(publish_each(&mut registry, &clock, &one_site), (2, 38));
    assert_eq!(registry.live_at(one_site[0], Level::Site), 2);
    assert_eq!(
        publish_each(&mut registry, &clock, &[native(0, 2, 0)]),
        (1, 0)
    );
}

#[test]
fn forty_sites_of_one_allocation_hold_eight_live_bundles_and_another_allocation_is_served() {
    let clock = clock();
    let mut registry = registry();
    // Each site publishes twice, the 2 of its own /48: only the /32 refuses, after eight of the
    // eighty (a global cap of 1 000 leaves the /32 its four times 2).
    let attempts: Vec<_> = (0..40)
        .flat_map(|site| (0..2).map(move |subnet| native(0, site, subnet)))
        .collect();
    assert_eq!(publish_each(&mut registry, &clock, &attempts), (8, 72));
    assert_eq!(registry.live_at(attempts[0], Level::Allocation), 8);
    assert_eq!(
        publish_each(&mut registry, &clock, &[native(1, 0, 0)]),
        (1, 0)
    );
}

#[test]
fn the_allocation_cap_is_four_times_the_prefix_cap_and_at_most_half_of_the_global_cap() {
    let clock = clock();
    let attempts: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    // (global cap, live bundles one allocation holds): min(8, floor(global / 2)), never below 2
    // while the global cap itself is not below 2.
    for (global_cap, held) in [
        (1_000, 8),
        (16, 8),
        (15, 7),
        (10, 5),
        (4, 2),
        (3, 2),
        (2, 2),
        (1, 1),
        (0, 0),
    ] {
        let mut registry = Registry::new(global_cap);
        assert_eq!(
            publish_each(&mut registry, &clock, &attempts).0,
            held,
            "global cap {global_cap}"
        );
    }
}

#[test]
fn a_new_registry_holds_nothing_at_any_level_so_a_restart_gives_every_level_its_allowance() {
    let clock = clock();
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    let one_allocation: Vec<_> = (0..40).map(|site| native(0, site, 0)).collect();
    // (name, sources, bundles live in a registry that filled its level)
    for (level, sources, live) in [
        ("base", vec![native(0, 1, 0); 5], 2),
        ("site", one_site, 2),
        ("allocation", one_allocation, 8),
    ] {
        let mut registry = registry();
        assert_eq!(
            publish_each(&mut registry, &clock, &sources).0,
            live,
            "{level}"
        );
        let mut restarted = self::registry();
        assert_eq!(restarted.level_entries(), [0, 0, 0], "{level}");
        assert_eq!(
            publish_each(&mut restarted, &clock, &sources).0,
            live,
            "{level} again"
        );
    }
}

#[test]
fn a_source_with_one_level_is_counted_at_the_base_prefix_alone() {
    let clock = clock();
    let mut registry = registry();
    assert_eq!(publish_each(&mut registry, &clock, &[PREFIX; 4]), (2, 2));
    assert_eq!(registry.level_entries(), [1, 0, 0]);
}

#[test]
fn a_refusal_at_the_allocation_level_charges_no_level() {
    let clock = clock();
    let mut registry = registry();
    let fill: Vec<_> = (0..4)
        .flat_map(|site| (0..2).map(move |subnet| native(0, site, subnet)))
        .collect();
    assert_eq!(publish_each(&mut registry, &clock, &fill), (8, 0));
    assert_eq!(registry.level_entries(), [8, 4, 1]);
    let fifth_site = native(0, 4, 0);
    assert_eq!(publish_each(&mut registry, &clock, &[fifth_site]), (0, 1));
    assert_eq!(registry.level_entries(), [8, 4, 1]);
    assert_eq!(registry.live_at(fifth_site, Level::Base), 0);
    assert_eq!(registry.live_at(fifth_site, Level::Site), 0);
}

#[test]
fn the_grace_gives_every_level_back_and_drops_the_empty_entries() {
    let clock = clock();
    let mut registry = registry();
    let sources = [native(0, 1, 0), native(0, 1, 1)];
    assert_eq!(publish_each(&mut registry, &clock, &sources), (2, 0));
    assert_eq!(registry.level_entries(), [2, 1, 1]);
    assert_eq!(registry.take_expired(START_MS + LIVE_LIFETIME_MS).len(), 2);
    assert_eq!(registry.level_entries(), [0, 0, 0]);
    assert_eq!(
        publish_each(&mut registry, &clock, &[native(0, 1, 0)]),
        (1, 0)
    );
}

#[test]
fn at_the_global_cap_a_new_site_and_a_new_allocation_are_refused_like_a_new_base_prefix() {
    let clock = clock();
    let mut registry = Registry::new(3);
    let fill: Vec<_> = (0..3).map(|site| native(site, 0, 0)).collect();
    assert_eq!(publish_each(&mut registry, &clock, &fill), (3, 0));
    let entries = registry.level_entries();
    for fresh in [PREFIX, native(5, 5, 5)] {
        assert_eq!(publish_each(&mut registry, &clock, &[fresh]), (0, 1));
    }
    assert_eq!(registry.level_entries(), entries);
}

#[test]
fn no_group_table_holds_more_entries_than_the_base_table() {
    let clock = clock();
    let mut registry = Registry::new(40);
    let mut live = Vec::new();
    for step in 0..120_u16 {
        let source = native(step % 3, step % 7, step);
        let account = bundle(&identity(&clock), START_MS);
        let id = *account.temporary_id().as_bytes();
        if registry.commit(account, START_MS, source) == Commit::Inserted {
            live.push(id);
        }
        if step % 3 == 2 && !live.is_empty() {
            registry.remove(&live.remove(0));
        }
        let [base, site, allocation] = registry.level_entries();
        assert!(
            allocation <= site && site <= base,
            "{step}: {base} {site} {allocation}"
        );
    }
}
