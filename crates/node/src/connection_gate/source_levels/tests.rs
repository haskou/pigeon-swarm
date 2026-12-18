// SPDX-License-Identifier: AGPL-3.0-only
//! The level rule: which levels a source counts at, "check every level, then charge", the
//! release of every level a hold charged, and the caps derived from the base cap.

use std::net::{IpAddr, Ipv6Addr};

use super::*;
use crate::connection_gate::source_prefix::PrefixLengths;

/// The keys of the address `text` under `ipv6_bits` of base prefix and the exact IPv4
/// address.
fn keys_of(text: &str, ipv6_bits: u8) -> SourceKeys {
    let address: IpAddr = text.parse().unwrap();
    PrefixLengths::new(32, ipv6_bits)
        .unwrap()
        .keys_of_ip(address)
}

/// The native IPv6 address `2001:db8:<site>:<subnet>::1`.
fn native(site: u16, subnet: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, site, subnet, 0, 0, 0, 1))
}

fn keys_at(address: IpAddr, ipv6_bits: u8) -> SourceKeys {
    PrefixLengths::new(32, ipv6_bits)
        .unwrap()
        .keys_of_ip(address)
}

/// How many holds of `amount` 1 the levels admit for the sources `sources`, in order.
fn admitted(levels: &mut SourceLevels<u64>, caps: &LevelCaps, sources: &[SourceKeys]) -> usize {
    sources
        .iter()
        .filter(|source| levels.try_add(Some(**source), caps, 1).is_ok())
        .count()
}

#[test]
fn from_share_gives_the_site_the_base_value_and_the_allocation_four_times_it_within_half_the_total()
{
    // The defaults of the limiters: publish share 2 of 64 verifications, notify 8 of 59,
    // the mailbox response share 16 MiB of 128 MiB and the directory 4 MiB of 32 MiB.
    let cases = [
        ((2, Some(64)), (2, 2, 8)),
        ((8, Some(59)), (8, 8, 29)),
        ((16, Some(128)), (16, 16, 64)),
        ((4, Some(32)), (4, 4, 16)),
        ((5, None), (5, 5, 20)),
    ];
    for ((base, total), (expected_base, site, allocation)) in cases {
        let caps = LevelCaps::from_share(base, total);
        assert_eq!(
            [
                caps.of(Level::Base),
                caps.of(Level::Site),
                caps.of(Level::Allocation)
            ],
            [expected_base, site, allocation],
            "base {base} of {total:?}"
        );
    }
}

#[test]
fn from_share_never_puts_the_allocation_below_the_site_nor_a_cap_above_the_total() {
    // A total whose half is below the base: the allocation stays at the site value.
    let caps = LevelCaps::from_share(2, Some(2));
    assert_eq!(caps.of(Level::Allocation), 2);
    // A base above the total is cut to it: the total refuses first.
    let caps = LevelCaps::from_share(10, Some(6));
    assert_eq!(
        [
            caps.of(Level::Base),
            caps.of(Level::Site),
            caps.of(Level::Allocation)
        ],
        [6, 6, 6]
    );
}

#[test]
fn the_caps_of_a_share_are_in_order_for_every_base_and_total() {
    for base in 0..=40_u64 {
        for total in (0..=100_u64).map(Some).chain([None]) {
            let caps = LevelCaps::from_share(base, total);
            let (low, site, high) = (
                caps.of(Level::Base),
                caps.of(Level::Site),
                caps.of(Level::Allocation),
            );
            assert!(low <= site && site <= high, "{base} of {total:?}");
            assert!(
                total.is_none_or(|total| high <= total),
                "{base} of {total:?}"
            );
            // Never more than four times the site, and the site is the base cap.
            assert_eq!(site, low);
            assert!(
                high <= site.saturating_mul(4).max(site),
                "{base} of {total:?}"
            );
        }
    }
}

#[test]
fn from_share_does_not_overflow_on_a_base_near_the_top_of_the_range() {
    let caps = LevelCaps::from_share(u64::MAX, None);
    assert_eq!(caps.of(Level::Allocation), u64::MAX);
}

#[test]
fn a_native_ipv6_source_counts_at_three_levels_and_an_ipv4_source_at_one() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(4, None);
    let v6 = keys_at(native(1, 1), 56);
    let v4 = keys_of("192.0.2.1", 56);
    let mapped = keys_of("::ffff:192.0.2.1", 56);
    levels.try_add(Some(v6), &caps, 1).unwrap();
    assert_eq!(levels.entries(), [1, 1, 1]);
    levels.try_add(Some(v4), &caps, 1).unwrap();
    assert_eq!(levels.entries(), [2, 1, 1], "an IPv4 source has one level");
    levels.try_add(Some(mapped), &caps, 1).unwrap();
    assert_eq!(
        levels.entries(),
        [2, 1, 1],
        "a folded source is the IPv4 address it embeds"
    );
    assert_eq!(levels.held_at(Some(v4), Level::Base), 2);
    assert_eq!(levels.held_at(Some(v4), Level::Site), 0, "no level to read");
}

#[test]
fn a_caller_with_no_address_counts_under_one_shared_key_at_the_base_level_only() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(2, None);
    assert!(levels.try_add(None, &caps, 1).is_ok());
    assert!(levels.try_add(None, &caps, 1).is_ok());
    assert_eq!(
        levels.try_add(None, &caps, 1),
        Err(Level::Base),
        "the unknown callers share the base cap, never no limit"
    );
    assert_eq!(levels.entries(), [1, 0, 0]);
    levels.subtract(None, 2);
    assert!(levels.is_empty());
}

#[test]
fn forty_base_prefixes_of_one_site_drain_the_site_cap_and_another_site_is_still_served() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(2, Some(64));
    // Forty /56 of the site 2001:db8:1::/48, one source each.
    let one_site: Vec<_> = (0..40)
        .map(|subnet| keys_at(native(1, subnet << 8), 56))
        .collect();
    assert_eq!(admitted(&mut levels, &caps, &one_site), 2);
    let other_site = keys_at(native(2, 0), 56);
    assert!(levels.try_add(Some(other_site), &caps, 1).is_ok());
}

#[test]
fn the_allocation_cap_bounds_many_sites_of_one_provider() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(2, Some(64));
    // 40 sites of 2001:db8::/32, each below its own /48 cap.
    let one_allocation: Vec<_> = (0..40).map(|site| keys_at(native(site, 0), 56)).collect();
    assert_eq!(admitted(&mut levels, &caps, &one_allocation), 8);
    let other_allocation = keys_at(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1)),
        56,
    );
    assert!(levels.try_add(Some(other_allocation), &caps, 1).is_ok());
}

#[test]
fn a_coarse_base_of_forty_bits_only_makes_the_base_level_stricter() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(2, Some(64));
    // Forty sites of one /40: the /40 base level refuses after two, below the /32 cap of
    // eight, and every level is still checked.
    let sources: Vec<_> = (0..40)
        .map(|site| keys_at(native(site & 0xff, 0), 40))
        .collect();
    assert_eq!(admitted(&mut levels, &caps, &sources), 2);
    assert_eq!(levels.entries(), [1, 2, 1]);
}

#[test]
fn a_fine_base_of_sixty_four_bits_is_still_bounded_by_the_site_level() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(2, Some(64));
    // Forty /64 of one /48: each is its own base key, and the /48 refuses after two.
    let sources: Vec<_> = (0..40)
        .map(|subnet| keys_at(native(1, subnet), 64))
        .collect();
    assert_eq!(admitted(&mut levels, &caps, &sources), 2);
    assert_eq!(levels.entries(), [2, 1, 1]);
}

#[test]
fn a_refusal_at_a_coarse_level_charges_no_level() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(1, None);
    // The /32 cap is four: fill it with four sites, one each.
    for site in 0..4 {
        levels
            .try_add(Some(keys_at(native(site, 0), 56)), &caps, 1)
            .unwrap();
    }
    assert_eq!(levels.entries(), [4, 4, 1]);
    let refused = levels.try_add(Some(keys_at(native(9, 0), 56)), &caps, 1);
    assert_eq!(refused, Err(Level::Allocation));
    assert_eq!(
        levels.entries(),
        [4, 4, 1],
        "the base and the /48 of the refused source were not charged"
    );
}

#[test]
fn the_first_level_over_its_cap_is_the_refusal() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(1, Some(64));
    let source = keys_at(native(1, 1), 56);
    levels.try_add(Some(source), &caps, 1).unwrap();
    assert_eq!(levels.try_add(Some(source), &caps, 1), Err(Level::Base));
    let sibling = keys_at(native(1, 0x0100), 56);
    assert_eq!(levels.try_add(Some(sibling), &caps, 1), Err(Level::Site));
}

#[test]
fn a_release_gives_back_every_level_and_drops_the_empty_entries() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(4, None);
    let first = keys_at(native(1, 1), 56);
    let sibling = keys_at(native(1, 0x0100), 56);
    levels.try_add(Some(first), &caps, 3).unwrap();
    levels.try_add(Some(sibling), &caps, 1).unwrap();
    assert_eq!(levels.entries(), [2, 1, 1]);
    levels.subtract(Some(first), 3);
    assert_eq!(
        levels.entries(),
        [1, 1, 1],
        "the shared levels keep the sibling"
    );
    assert_eq!(levels.held_at(Some(sibling), Level::Site), 1);
    levels.subtract(Some(sibling), 1);
    assert!(levels.is_empty(), "a zero entry is removed at every level");
}

#[test]
fn a_release_of_a_key_that_holds_nothing_changes_nothing() {
    let mut levels = SourceLevels::<u64>::default();
    levels.subtract(Some(keys_at(native(1, 1), 56)), 1);
    assert!(levels.is_empty(), "no entry was made by a release");
}

#[test]
fn an_amount_that_overflows_the_count_is_refused() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(u64::MAX, None);
    let source = keys_at(native(1, 1), 56);
    levels.try_add(Some(source), &caps, u64::MAX).unwrap();
    assert_eq!(levels.try_add(Some(source), &caps, 1), Err(Level::Base));
}

#[test]
fn the_debug_of_the_levels_prints_counts_and_no_prefix() {
    let mut levels = SourceLevels::<u64>::default();
    let caps = LevelCaps::from_share(4, None);
    levels
        .try_add(Some(keys_at(native(0xabcd, 0x1234), 56)), &caps, 1)
        .unwrap();
    let shown = format!("{levels:?}");
    assert_eq!(
        shown,
        "SourceLevels { base_entries: 1, site_entries: 1, allocation_entries: 1 }"
    );
}

/// A count that remembers the level it was last changed at, to show which level a closure got.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Marked {
    level: Option<usize>,
    value: u64,
}

impl Held for Marked {
    fn is_empty(&self) -> bool {
        self.value == 0
    }
}

fn marked_levels(source: SourceKeys) -> SourceLevels<Marked> {
    let mut levels = SourceLevels::default();
    levels.charge(Some(source), |level, held| {
        *held = Marked {
            level: Some(level.index()),
            value: 1,
        };
    });
    levels
}

#[test]
fn charge_and_release_tell_the_closure_the_level_it_works_on() {
    let source = keys_of("2001:db8:1:2::1", 56);
    let mut levels = marked_levels(source);
    for (level, index) in [(Level::Base, 0), (Level::Site, 1), (Level::Allocation, 2)] {
        assert_eq!(
            levels.get_at(Some(source), level),
            Marked {
                level: Some(index),
                value: 1
            }
        );
    }
    // A release sees the same levels, and only the level it empties loses its entry.
    levels.release(Some(source), |level, held| {
        if level == Level::Site {
            held.value = 0;
        }
    });
    assert_eq!(levels.entries(), [1, 0, 1]);
}

#[test]
fn a_single_level_source_is_charged_at_the_base_level_alone() {
    let source = keys_of("192.0.2.9", 56);
    let levels = marked_levels(source);
    assert_eq!(levels.entries(), [1, 0, 0]);
    assert_eq!(levels.get_at(Some(source), Level::Site), Marked::default());
}

#[test]
fn remove_at_drops_one_level_and_leaves_the_others() {
    let source = keys_of("2001:db8:1:2::1", 56);
    let mut levels = marked_levels(source);
    let removed = levels.remove_at(Some(source), Level::Site);
    assert_eq!(removed.map(|held| held.level), Some(Some(1)));
    assert_eq!(levels.entries(), [1, 0, 1]);
    assert_eq!(levels.remove_at(Some(source), Level::Site), None);
    assert_eq!(
        levels.remove_at(Some(keys_of("192.0.2.9", 56)), Level::Site),
        None,
        "a source with no key at the level removes nothing"
    );
    assert_eq!(levels.entries(), [1, 0, 1]);
}

#[test]
fn retain_keeps_what_the_closure_keeps_per_level() {
    let source = keys_of("2001:db8:1:2::1", 56);
    let other = keys_of("2001:db8:2:2::1", 56);
    let mut levels = marked_levels(source);
    levels.charge(Some(other), |_, held| held.value += 1);
    assert_eq!(levels.entries(), [2, 2, 1]);
    // Drops the site level and every entry above 1 at the other levels.
    levels.retain(|level, held| level != Level::Site && held.value <= 1);
    assert_eq!(
        levels.entries(),
        [2, 0, 0],
        "the shared /32 holds 2 and goes too"
    );
}

#[test]
fn within_range_is_four_times_the_base_up_to_the_ceiling_and_never_below_the_base() {
    // Register burst 64 of 1024 and 60 an hour of 3600; intro and linking values.
    let cases = [
        ((64, 1_024), (64, 256)),
        ((60, 3_600), (60, 240)),
        ((5, 20), (5, 20)),
        ((10, 60), (10, 40)),
        ((20, 20), (20, 20)),
        ((30, 60), (30, 60)),
    ];
    for ((base, ceiling), (site, allocation)) in cases {
        let caps = LevelCaps::within_range(base, ceiling);
        assert_eq!(
            [
                caps.of(Level::Base),
                caps.of(Level::Site),
                caps.of(Level::Allocation)
            ],
            [base, site, allocation],
            "base {base} of range {ceiling}"
        );
    }
    for ceiling in 1..60_u64 {
        for base in 1..=ceiling {
            let caps = LevelCaps::within_range(base, ceiling);
            assert!(caps.of(Level::Site) <= caps.of(Level::Allocation));
            assert!(caps.of(Level::Allocation) <= ceiling);
        }
    }
}

#[test]
fn put_at_sets_one_level_and_an_empty_value_removes_it() {
    let source = keys_of("2001:db8:1:2::1", 56);
    let mut levels = marked_levels(source);
    levels.put_at(
        Some(source),
        Level::Site,
        Marked {
            level: None,
            value: 7,
        },
    );
    assert_eq!(levels.get_at(Some(source), Level::Site).value, 7);
    assert_eq!(levels.get_at(Some(source), Level::Base).value, 1);
    levels.put_at(Some(source), Level::Site, Marked::default());
    assert_eq!(levels.entries(), [1, 0, 1]);
    let v4 = keys_of("192.0.2.9", 56);
    levels.put_at(
        Some(v4),
        Level::Allocation,
        Marked {
            level: None,
            value: 1,
        },
    );
    assert_eq!(
        levels.entries(),
        [1, 0, 1],
        "no key at that level, nothing set"
    );
}

#[test]
fn an_optional_cell_is_empty_when_it_holds_nothing_and_the_table_drops_it() {
    let source = keys_of("2001:db8:1:2::1", 56);
    let mut levels: SourceLevels<Option<u8>> = SourceLevels::default();
    levels.charge(Some(source), |_, cell| *cell = Some(3));
    assert_eq!(levels.entries(), [1, 1, 1]);
    assert!(!Some(3_u8).is_empty());
    assert!(None::<u8>.is_empty());
    levels.put_at(Some(source), Level::Site, None);
    assert_eq!(levels.entries(), [1, 0, 1], "an empty cell is no entry");
    levels.release(Some(source), |_, cell| *cell = None);
    assert!(
        levels.is_empty(),
        "a released cell that holds nothing is removed"
    );
}

#[test]
fn has_key_and_prefix_at_name_the_levels_a_source_has_a_key_at() {
    let native = keys_of("2001:db8:1:2::1", 56);
    let v4 = keys_of("192.0.2.9", 56);
    for level in Level::ALL {
        assert!(has_key(Some(native), level));
        assert!(prefix_at(native, level).is_some());
    }
    assert_eq!(prefix_at(native, Level::Base), Some(native.base));
    assert_eq!(prefix_at(native, Level::Site), native.site);
    assert_eq!(prefix_at(native, Level::Allocation), native.allocation);
    assert_ne!(
        prefix_at(native, Level::Site),
        prefix_at(native, Level::Allocation)
    );
    assert!(has_key(Some(v4), Level::Base));
    assert!(!has_key(Some(v4), Level::Site));
    assert!(!has_key(Some(v4), Level::Allocation));
    assert!(has_key(None, Level::Base));
    assert!(!has_key(None, Level::Site));
    assert!(!has_key(None, Level::Allocation));
}

#[test]
fn within_range_at_is_the_cap_of_the_level_as_a_u32_never_above_the_ceiling() {
    assert_eq!(LevelCaps::within_range_at(64, 1_024, Level::Base), 64);
    assert_eq!(LevelCaps::within_range_at(64, 1_024, Level::Site), 64);
    assert_eq!(
        LevelCaps::within_range_at(64, 1_024, Level::Allocation),
        256
    );
    assert_eq!(
        LevelCaps::within_range_at(60, 3_600, Level::Allocation),
        240
    );
    assert_eq!(
        LevelCaps::within_range_at(900, 1_024, Level::Allocation),
        1_024
    );
}
