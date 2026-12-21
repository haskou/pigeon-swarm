// SPDX-License-Identifier: AGPL-3.0-only
//! The cap setting, the stale rule (fixed constants after Bitcoin Core's
//! `IsTerrible`), the failed-dial rule, the dial order and the eviction of a
//! full cache (the networks design, section 4.3.1 item 1).

use libp2p::PeerId;
use pigeon_net::dial_filter::DialPolicy;

use super::{
    CacheEntry, DAY_MS, HOUR_MS, MINUTE_MS, NOW_MS, PeerCacheCap, cache_of, dial_address, entry,
    new_peer, only_entry, peers_of, success_at,
};
use crate::{
    identity::test_keypair,
    peer_cache::{CacheWrite, is_stale},
};

// --- the cap setting ------------------------------------------------------------------------

#[test]
fn the_cap_accepts_256_to_4096_entries() {
    assert!(PeerCacheCap::new(255).is_err());
    assert_eq!(PeerCacheCap::new(256).unwrap().entries(), 256);
    assert_eq!(PeerCacheCap::new(4_096).unwrap().entries(), 4_096);
    assert!(PeerCacheCap::new(4_097).is_err());
    assert!(PeerCacheCap::new(0).is_err());
}

#[test]
fn the_default_cap_is_256() {
    assert_eq!(PeerCacheCap::default().entries(), 256);
}

#[test]
fn the_per_group_cap_is_a_32nd_of_the_cap_rounded_down() {
    assert_eq!(PeerCacheCap::new(256).unwrap().per_group(), 8);
    assert_eq!(PeerCacheCap::new(4_096).unwrap().per_group(), 128);
    assert_eq!(PeerCacheCap::new(319).unwrap().per_group(), 9);
    assert_eq!(PeerCacheCap::new(320).unwrap().per_group(), 10);
}

// --- stale --------------------------------------------------------------------------------

fn aged(last_success_ms: u64, failed_dials: u8) -> CacheEntry {
    entry(new_peer(), [40, 1, 0, 1], last_success_ms, failed_dials)
}

#[test]
fn an_entry_is_stale_only_after_30_days_without_success() {
    assert!(!is_stale(&aged(NOW_MS - 30 * DAY_MS + 1_000, 0), NOW_MS));
    assert!(!is_stale(&aged(NOW_MS - 30 * DAY_MS, 0), NOW_MS));
    assert!(is_stale(&aged(NOW_MS - 30 * DAY_MS - 1_000, 0), NOW_MS));
}

#[test]
fn ten_failures_make_an_entry_stale_only_after_7_days_without_success() {
    assert!(!is_stale(&aged(NOW_MS - 7 * DAY_MS - 1_000, 9), NOW_MS));
    assert!(is_stale(&aged(NOW_MS - 7 * DAY_MS - 1_000, 10), NOW_MS));
    assert!(is_stale(&aged(NOW_MS - 7 * DAY_MS - 1_000, 255), NOW_MS));
    assert!(!is_stale(&aged(NOW_MS - 7 * DAY_MS, 10), NOW_MS));
    assert!(!is_stale(&aged(NOW_MS - 7 * DAY_MS + 1_000, 255), NOW_MS));
}

#[test]
fn a_success_more_than_10_minutes_in_the_future_is_stale() {
    assert!(!is_stale(&aged(NOW_MS + 10 * MINUTE_MS - 1_000, 0), NOW_MS));
    assert!(!is_stale(&aged(NOW_MS + 10 * MINUTE_MS, 0), NOW_MS));
    assert!(is_stale(&aged(NOW_MS + 10 * MINUTE_MS + 1_000, 0), NOW_MS));
    assert!(is_stale(&aged(u64::MAX, 0), NOW_MS));
}

#[test]
fn the_stale_rule_does_not_overflow_at_the_start_of_time() {
    assert!(!is_stale(&aged(0, 0), 0));
    assert!(is_stale(&aged(0, 0), 30 * DAY_MS + 1));
}

// --- failed dials -------------------------------------------------------------------------

#[test]
fn a_failed_dial_counts_only_when_another_dial_of_the_round_authenticated() {
    let peer = new_peer();
    let mut cache = cache_of(
        vec![entry(peer, [40, 1, 0, 1], NOW_MS - DAY_MS, 4)],
        DialPolicy::Public,
    );
    cache.record_failed_round(&[peer], false);
    assert_eq!(
        only_entry(&cache).failed_dials,
        4,
        "an offline round burns nothing"
    );
    cache.record_failed_round(&[peer], true);
    assert_eq!(only_entry(&cache).failed_dials, 5);
}

#[test]
fn failed_dials_saturate_at_255() {
    let peer = new_peer();
    let mut cache = cache_of(
        vec![entry(peer, [40, 1, 0, 1], NOW_MS - DAY_MS, 254)],
        DialPolicy::Public,
    );
    cache.record_failed_round(&[peer], true);
    cache.record_failed_round(&[peer], true);
    assert_eq!(only_entry(&cache).failed_dials, 255);
}

#[test]
fn a_stale_entry_is_kept_for_staleness_alone() {
    let peer = new_peer();
    let cache = cache_of(
        vec![entry(peer, [40, 1, 0, 1], NOW_MS - 365 * DAY_MS, 200)],
        DialPolicy::Public,
    );
    assert_eq!(peers_of(&cache), vec![peer]);
    assert_eq!(
        cache.dial_plan(NOW_MS),
        vec![dial_address([40, 1, 0, 1], peer)]
    );
}

// --- dial order -----------------------------------------------------------------------------

#[test]
fn stale_entries_are_dialled_after_every_live_one() {
    let stale = new_peer();
    let live = new_peer();
    let cache = cache_of(
        vec![
            entry(stale, [40, 1, 0, 1], NOW_MS - 31 * DAY_MS, 0),
            entry(live, [41, 1, 0, 1], NOW_MS - 29 * DAY_MS, 0),
        ],
        DialPolicy::Public,
    );
    assert_eq!(
        cache.dial_plan(NOW_MS),
        vec![
            dial_address([41, 1, 0, 1], live),
            dial_address([40, 1, 0, 1], stale)
        ]
    );
}

#[test]
fn live_entries_alternate_across_groups_newest_first_inside_a_group() {
    let (a_new, a_old, b_new, b_old) = (new_peer(), new_peer(), new_peer(), new_peer());
    let cache = cache_of(
        vec![
            entry(a_old, [40, 1, 0, 2], NOW_MS - 3 * HOUR_MS, 0),
            entry(a_new, [40, 1, 0, 1], NOW_MS - HOUR_MS, 0),
            entry(b_old, [41, 1, 0, 2], NOW_MS - 4 * HOUR_MS, 0),
            entry(b_new, [41, 1, 0, 1], NOW_MS - 2 * HOUR_MS, 0),
        ],
        DialPolicy::Public,
    );
    let plan = cache.dial_plan(NOW_MS);
    assert_eq!(
        plan,
        vec![
            dial_address([40, 1, 0, 1], a_new),
            dial_address([41, 1, 0, 1], b_new),
            dial_address([40, 1, 0, 2], a_old),
            dial_address([41, 1, 0, 2], b_old),
        ]
    );
}

// --- eviction of a full cache ---------------------------------------------------------------

/// A full default cache: 32 groups of 8, first octet 40 to 71, every entry
/// live and last successful 5 h ago, `adjust` applied before load.
fn full_cache(adjust: impl Fn(usize, &mut CacheEntry)) -> (super::PeerCache, Vec<PeerId>) {
    let mut entries: Vec<CacheEntry> = (0..256)
        .map(|index| {
            let group = u8::try_from(40 + index / 8).unwrap();
            let host = u8::try_from(index % 8 + 1).unwrap();
            entry(
                new_peer(),
                [group, 1, 0, host],
                NOW_MS - 5 * HOUR_MS - u64::try_from(index).unwrap(),
                0,
            )
        })
        .collect();
    for (index, item) in entries.iter_mut().enumerate() {
        adjust(index, item);
    }
    let peers = entries.iter().map(|item| item.peer_id).collect();
    (cache_of(entries, DialPolicy::Public), peers)
}

#[test]
fn a_known_peer_is_updated_in_place_in_a_full_cache() {
    let keypair = test_keypair();
    let known = keypair.public().to_peer_id();
    let (mut cache, _) = full_cache(|index, item| {
        if index == 0 {
            *item = entry(known, [40, 1, 0, 1], NOW_MS - 5 * HOUR_MS, 3);
        }
    });
    assert_eq!(
        cache.record_success(success_at(&keypair, [40, 1, 0, 1]), NOW_MS),
        CacheWrite::Written
    );
    assert_eq!(cache.entries().len(), 256);
}

#[test]
fn a_newcomer_of_a_full_group_replaces_that_groups_stale_entry_with_most_failures() {
    let (mut cache, peers) = full_cache(|index, item| match index {
        1 => item.last_success_ms = NOW_MS - 31 * DAY_MS,
        2 => {
            item.last_success_ms = NOW_MS - 31 * DAY_MS;
            item.failed_dials = 9;
        }
        200 => {
            item.last_success_ms = NOW_MS - 31 * DAY_MS;
            item.failed_dials = 50;
        }
        _ => {}
    });
    let newcomer = test_keypair();
    let write = cache.record_success(success_at(&newcomer, [40, 1, 9, 9]), NOW_MS);
    assert_eq!(write, CacheWrite::Replaced(peers[2]));
    assert!(peers_of(&cache).contains(&newcomer.public().to_peer_id()));
    assert_eq!(cache.entries().len(), 256);
}

#[test]
fn a_newcomer_of_a_full_live_group_test_dials_that_groups_oldest() {
    let (mut cache, peers) = full_cache(|_, _| {});
    let newcomer = test_keypair();
    let write = cache.record_success(success_at(&newcomer, [40, 1, 9, 9]), NOW_MS);
    assert_eq!(
        write,
        CacheWrite::TestDial {
            candidate: peers[7]
        }
    );
    assert!(!peers_of(&cache).contains(&newcomer.public().to_peer_id()));
}

#[test]
fn a_candidate_with_a_success_in_the_last_4_hours_is_kept_and_the_newcomer_dropped() {
    let (mut cache, _) = full_cache(|index, item| {
        if index < 8 {
            item.last_success_ms = NOW_MS - 4 * HOUR_MS + 1_000;
        }
    });
    let newcomer = test_keypair();
    let write = cache.record_success(success_at(&newcomer, [40, 1, 9, 9]), NOW_MS);
    assert_eq!(write, CacheWrite::Dropped);
    assert!(!peers_of(&cache).contains(&newcomer.public().to_peer_id()));
}

#[test]
fn a_candidate_whose_success_is_exactly_4_hours_old_gets_a_test_dial() {
    let (mut cache, peers) = full_cache(|index, item| {
        if index < 8 {
            item.last_success_ms = NOW_MS - 4 * HOUR_MS + 1_000;
        }
        if index == 3 {
            item.last_success_ms = NOW_MS - 4 * HOUR_MS;
        }
    });
    let write = cache.record_success(success_at(&test_keypair(), [40, 1, 9, 9]), NOW_MS);
    assert_eq!(
        write,
        CacheWrite::TestDial {
            candidate: peers[3]
        }
    );
}

#[test]
fn a_newcomer_of_a_new_group_replaces_the_stale_entry_with_most_failures() {
    let (mut cache, peers) = full_cache(|index, item| match index {
        10 => {
            item.last_success_ms = NOW_MS - 31 * DAY_MS;
            item.failed_dials = 3;
        }
        100 => {
            item.last_success_ms = NOW_MS - 8 * DAY_MS;
            item.failed_dials = 12;
        }
        _ => {}
    });
    let write = cache.record_success(success_at(&test_keypair(), [90, 1, 0, 1]), NOW_MS);
    assert_eq!(write, CacheWrite::Replaced(peers[100]));
}

#[test]
fn stale_ties_go_to_the_oldest_success() {
    let (mut cache, peers) = full_cache(|index, item| match index {
        10 => {
            item.last_success_ms = NOW_MS - 31 * DAY_MS;
            item.failed_dials = 5;
        }
        20 => {
            item.last_success_ms = NOW_MS - 40 * DAY_MS;
            item.failed_dials = 5;
        }
        _ => {}
    });
    let write = cache.record_success(success_at(&test_keypair(), [90, 1, 0, 1]), NOW_MS);
    assert_eq!(write, CacheWrite::Replaced(peers[20]));
}

#[test]
fn with_nothing_stale_the_largest_groups_oldest_gets_the_test_dial() {
    // Group 40 keeps 8 entries; every other group holds 7 or fewer, and a
    // lone entry of group 200 is older than every entry of group 40.
    let mut entries: Vec<CacheEntry> = (0..8)
        .map(|host| {
            entry(
                new_peer(),
                [40, 1, 0, host + 1],
                NOW_MS - 5 * HOUR_MS - u64::from(host),
                0,
            )
        })
        .collect();
    let oldest_of_largest = entries[7].peer_id;
    for index in 0..247_u16 {
        let group = u8::try_from(41 + index / 7).unwrap();
        let host = u8::try_from(index % 7 + 1).unwrap();
        entries.push(entry(
            new_peer(),
            [group, 1, 0, host],
            NOW_MS - 5 * HOUR_MS,
            0,
        ));
    }
    entries.push(entry(new_peer(), [200, 1, 0, 1], NOW_MS - 20 * DAY_MS, 0));
    let mut cache = cache_of(entries, DialPolicy::Public);
    assert_eq!(cache.entries().len(), 256);
    let write = cache.record_success(success_at(&test_keypair(), [201, 1, 0, 1]), NOW_MS);
    assert_eq!(
        write,
        CacheWrite::TestDial {
            candidate: oldest_of_largest
        }
    );
}

#[test]
fn at_most_ten_test_dials_are_pending() {
    let (mut cache, _) = full_cache(|_, _| {});
    for group in 0..10_u8 {
        let write =
            cache.record_success(success_at(&test_keypair(), [40 + group, 1, 9, 9]), NOW_MS);
        assert!(
            matches!(write, CacheWrite::TestDial { .. }),
            "{group}: {write:?}"
        );
    }
    let write = cache.record_success(success_at(&test_keypair(), [50, 1, 9, 9]), NOW_MS);
    assert_eq!(write, CacheWrite::Dropped);
}
