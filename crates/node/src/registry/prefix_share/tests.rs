// SPDX-License-Identifier: AGPL-3.0-only
//! The share of one source key at each of its levels: its figure, the allowance after a
//! restart, the release of a removed mailbox and the shared key of a source-less request.

use super::*;
use crate::connection_gate::{SourcePrefix, native_source};

/// The source of an IPv4 requester `n`: one level, the base prefix.
const fn prefix(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

/// The native IPv6 source in the `/56` number `subnet` of the `/48` number `site` of the
/// `/32` number `allocation` (a `/56` base, a `/48` and a `/32`).
fn native(allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    native_source(0x2001, 0x0db8 + allocation, site, subnet)
}

fn id(byte: u8) -> MailboxId {
    MailboxId::new([byte; 32])
}

fn slots(max_mailboxes: u64) -> NonZeroU64 {
    NonZeroU64::new(max_mailboxes).unwrap()
}

fn divisor(divisor: u32) -> PrefixDivisor {
    PrefixDivisor::new(divisor).unwrap()
}

/// The caps of a node with 1 024 mailboxes at the default divisor: `S` 16 at the base prefix
/// and the `/48`, 64 at the `/32`.
fn default_caps() -> LevelCaps {
    share_caps_of(slots(1_024), PrefixDivisor::DEFAULT)
}

/// The caps of a source that counts at one level only, whose share is `share_value`.
fn caps(share_value: u64) -> LevelCaps {
    LevelCaps::from_share(share_value, None)
}

/// A source of fresh mailbox ids.
#[derive(Default)]
struct Mailboxes(u64);

impl Mailboxes {
    fn next(&mut self) -> MailboxId {
        let mut bytes = [0xA0; 32];
        bytes[..8].copy_from_slice(&self.0.to_be_bytes());
        self.0 += 1;
        MailboxId::new(bytes)
    }
}

/// `count` mailboxes taken by `source`, with ids from `first` up.
fn take(share: &mut PrefixShare, source: Option<SourceKeys>, first: u8, count: u8) {
    for byte in first..first + count {
        share.charge(source, id(byte));
    }
}

/// How many more mailboxes `source` may take under `caps`, one by one.
fn room_of(
    share: &mut PrefixShare,
    source: Option<SourceKeys>,
    caps: &LevelCaps,
    ids: &mut Mailboxes,
) -> u64 {
    let mut taken: u64 = 0;
    while share.has_room(source, caps) && taken < 1_000 {
        share.charge(source, ids.next());
        taken += 1;
    }
    taken
}

/// How many of `sources` get one mailbox each, in order.
fn served(
    share: &mut PrefixShare,
    sources: &[SourceKeys],
    caps: &LevelCaps,
    ids: &mut Mailboxes,
) -> usize {
    sources
        .iter()
        .filter(|source| {
            let room = share.has_room(Some(**source), caps);
            if room {
                share.charge(Some(**source), ids.next());
            }
            room
        })
        .count()
}

#[test]
fn the_share_is_max_of_eight_and_max_mailboxes_over_the_divisor() {
    // (max_mailboxes, divisor, share)
    let cases = [
        (1_024, 64, 16),
        (1_024, 2, 512),
        (1_024, 1_024, 8),
        (100, 64, 8),
        (10_000, 1_024, 9),
        (10_000, 64, 156),
        // Below the floor the share is the whole node.
        (4, 64, 4),
        (1, 2, 1),
        (8, 2, 8),
        (9, 2, 8),
    ];
    for (max_mailboxes, divisor_value, expected) in cases {
        assert_eq!(
            share_of(slots(max_mailboxes), divisor(divisor_value)),
            expected,
            "{max_mailboxes} slots over {divisor_value}"
        );
    }
}

#[test]
fn the_divisor_setting_refuses_values_outside_2_to_1024() {
    for refused in [0, 1, 1_025, u32::MAX] {
        assert_eq!(
            PrefixDivisor::new(refused),
            Err(PrefixDivisorError),
            "{refused}"
        );
    }
    for accepted in [2, 64, 1_024] {
        assert_eq!(PrefixDivisor::new(accepted).unwrap().get(), accepted);
    }
    assert_eq!(PrefixDivisor::default().get(), 64);
}

#[test]
fn a_key_stops_at_its_share_and_another_key_still_has_room() {
    let mut share = PrefixShare::default();
    take(&mut share, Some(prefix(1)), 1, 15);
    assert!(share.has_room(Some(prefix(1)), &caps(16)));
    take(&mut share, Some(prefix(1)), 100, 1);
    assert!(!share.has_room(Some(prefix(1)), &caps(16)));
    assert!(share.has_room(Some(prefix(2)), &caps(16)));
}

#[test]
fn a_removed_mailbox_returns_its_place_to_its_prefix() {
    let mut share = PrefixShare::default();
    take(&mut share, Some(prefix(1)), 1, 8);
    assert!(!share.has_room(Some(prefix(1)), &caps(8)));
    share.release(&id(3));
    assert!(share.has_room(Some(prefix(1)), &caps(8)));
    // A second release of the same mailbox gives nothing back.
    share.release(&id(3));
    take(&mut share, Some(prefix(1)), 50, 1);
    assert!(!share.has_room(Some(prefix(1)), &caps(8)));
}

#[test]
fn a_register_with_no_source_counts_under_one_shared_key() {
    let mut share = PrefixShare::default();
    take(&mut share, None, 1, 8);
    assert!(
        !share.has_room(None, &caps(8)),
        "the sourceless key is not exempt"
    );
    assert!(
        share.has_room(Some(prefix(1)), &caps(8)),
        "and not the key of a prefix"
    );
}

#[test]
fn after_a_restart_a_key_may_take_its_share_less_what_was_held_down_to_eight() {
    // S = 16: a held node of 16 leaves 8, a held node of 4 leaves 12, an
    // empty node leaves 16, and no held count leaves less than 8.
    let cases = [(0, 16), (4, 12), (8, 8), (16, 8), (1_000, 8)];
    for (held, expected) in cases {
        let mut share = PrefixShare::after_restart(held);
        assert_eq!(
            room_of(
                &mut share,
                Some(prefix(1)),
                &caps(16),
                &mut Mailboxes::default()
            ),
            expected,
            "held {held}"
        );
    }
}

#[test]
fn a_share_below_the_floor_is_not_reduced_by_what_was_held() {
    let mut share = PrefixShare::after_restart(3);
    assert_eq!(
        room_of(
            &mut share,
            Some(prefix(1)),
            &caps(4),
            &mut Mailboxes::default()
        ),
        4
    );
}

#[test]
fn removing_a_mailbox_held_before_the_restart_widens_every_allowance() {
    // S = 16: 16 - min(12, 8) = 8.
    assert_eq!(
        room_of(
            &mut PrefixShare::after_restart(12),
            Some(prefix(1)),
            &caps(16),
            &mut Mailboxes::default()
        ),
        8
    );
    let mut share = PrefixShare::after_restart(12);
    for byte in 0..8_u8 {
        share.release(&id(byte));
    }
    // U = 4: 16 - 4 = 12.
    assert_eq!(
        room_of(
            &mut share,
            Some(prefix(1)),
            &caps(16),
            &mut Mailboxes::default()
        ),
        12
    );
}

#[test]
fn the_debug_form_counts_and_names_no_key_or_mailbox() {
    let mut share = PrefixShare::after_restart(2);
    take(&mut share, Some(prefix(0xAABB_CCDD)), 0xEE, 1);
    let text = format!("{share:?}");
    assert!(text.contains("mailboxes: 1"), "{text}");
    assert!(text.contains("sources: [1, 0, 0]"), "{text}");
    for hidden in ["238", "ee", "AABB", "aabb", "2864434397"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
}

// --- the levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ---

#[test]
fn the_32_cap_is_four_shares_at_most_half_of_the_slots_and_never_below_the_share() {
    // (max_mailboxes, divisor, /48 cap, /32 cap)
    let cases = [
        (1_024, 64, 16, 64),
        (1_024, 2, 512, 512),
        (1_024, 1_024, 8, 32),
        (100, 64, 8, 32),
        (10_000, 64, 156, 624),
        (20, 64, 8, 10),
        (9, 64, 8, 8),
        (4, 64, 4, 4),
        (1, 2, 1, 1),
    ];
    for (max_mailboxes, divisor_value, site, allocation) in cases {
        let caps = share_caps_of(slots(max_mailboxes), divisor(divisor_value));
        assert_eq!(
            [Level::Base, Level::Site, Level::Allocation].map(|level| caps.of(level)),
            [site, site, allocation],
            "{max_mailboxes} slots over {divisor_value}"
        );
    }
}

#[test]
fn forty_base_prefixes_of_one_site_take_the_site_share_once_and_another_site_is_served() {
    let mut share = PrefixShare::default();
    let mut ids = Mailboxes::default();
    let caps = default_caps();
    let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
    // Each /56 holds one mailbox, far below its own share of 16: only the /48 refuses, and
    // exactly 40 - 16 of the 40 are refused.
    let served = served(&mut share, &one_site, &caps, &mut ids);
    assert_eq!(served, 16);
    assert_eq!(one_site.len() - served, 24);
    assert!(share.has_room(Some(native(0, 2, 0)), &caps));
}

#[test]
fn forty_sites_of_one_allocation_take_the_allocation_share_once_and_another_is_served() {
    let mut share = PrefixShare::default();
    let mut ids = Mailboxes::default();
    let caps = default_caps();
    // Each of 40 sites asks for four mailboxes, from four /56 of its own: no /48 is at its 16,
    // only the /32 refuses, after exactly 64 of the 160.
    let attempts: Vec<_> = (0..40)
        .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
        .collect();
    let served = served(&mut share, &attempts, &caps, &mut ids);
    assert_eq!(served, 64);
    assert_eq!(attempts.len() - served, 96);
    assert!(share.has_room(Some(native(1, 0, 0)), &caps));
}

#[test]
fn a_native_source_and_an_ipv4_source_with_the_same_share_do_not_meet() {
    let mut share = PrefixShare::default();
    let mut ids = Mailboxes::default();
    let caps = default_caps();
    assert_eq!(room_of(&mut share, Some(prefix(1)), &caps, &mut ids), 16);
    assert_eq!(
        room_of(&mut share, Some(native(0, 1, 0)), &caps, &mut ids),
        16,
        "an IPv4 source has one level and shares none with a native one"
    );
    assert_eq!(share.held_by_source.entries(), [2, 1, 1]);
}

#[test]
fn a_refusal_at_the_allocation_level_charges_no_level() {
    let mut share = PrefixShare::default();
    let mut ids = Mailboxes::default();
    let caps = default_caps();
    // Four sites fill the /32 with 16 mailboxes each, one per /56.
    let fill: Vec<_> = (0..4)
        .flat_map(|site| (0..16).map(move |subnet| native(0, site, subnet)))
        .collect();
    assert_eq!(served(&mut share, &fill, &caps, &mut ids), 64);
    assert_eq!(share.held_by_source.entries(), [64, 4, 1]);
    let fifth_site = native(0, 4, 0);
    assert!(!share.has_room(Some(fifth_site), &caps));
    assert_eq!(
        share.held_by_source.entries(),
        [64, 4, 1],
        "a refused source adds no entry at any level"
    );
}

#[test]
fn a_release_gives_back_every_level_and_drops_the_empty_entries() {
    let mut share = PrefixShare::default();
    let (first, sibling) = (native(0, 1, 0), native(0, 1, 1));
    share.charge(Some(first), id(1));
    share.charge(Some(sibling), id(2));
    assert_eq!(share.held_by_source.entries(), [2, 1, 1]);
    share.release(&id(1));
    assert_eq!(share.held_by_source.entries(), [1, 1, 1]);
    share.release(&id(2));
    assert_eq!(share.held_by_source.entries(), [0, 0, 0]);
}

#[test]
fn no_group_table_holds_more_entries_than_the_base_table() {
    let mut share = PrefixShare::default();
    let mut ids = Mailboxes::default();
    let caps = default_caps();
    for step in 0..120_u16 {
        let source = native(step % 3, step % 7, step);
        if share.has_room(Some(source), &caps) {
            share.charge(Some(source), ids.next());
        }
        if step % 5 == 4 {
            share.release(&MailboxId::new({
                let mut bytes = [0xA0; 32];
                bytes[..8].copy_from_slice(&u64::from(step / 5).to_be_bytes());
                bytes
            }));
        }
        let [base, site, allocation] = share.held_by_source.entries();
        assert!(
            allocation <= site && site <= base,
            "{step}: {base} {site} {allocation}"
        );
    }
}

#[test]
fn a_restart_leaves_a_source_of_one_level_the_share_less_what_was_held_down_to_eight() {
    // The base level alone: an IPv4 source. S = 16, F = 8.
    for (held, expected) in [(0, 16), (8, 8), (20, 8)] {
        let mut share = PrefixShare::after_restart(held);
        assert_eq!(
            room_of(
                &mut share,
                Some(prefix(1)),
                &default_caps(),
                &mut Mailboxes::default()
            ),
            expected,
            "held {held}"
        );
    }
}

#[test]
fn a_restart_shrinks_the_site_share_by_what_was_held_down_to_its_floor() {
    // The /48 allowance is 16 - min(U, 8): forty /56 of one /48 take that many together.
    for (held, expected) in [(0, 16), (4, 12), (8, 8), (20, 8), (1_000, 8)] {
        let mut share = PrefixShare::after_restart(held);
        let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
        assert_eq!(
            served(
                &mut share,
                &one_site,
                &default_caps(),
                &mut Mailboxes::default()
            ),
            expected,
            "held {held}"
        );
    }
}

#[test]
fn a_restart_shrinks_the_allocation_share_by_what_was_held_down_to_four_floors() {
    // The /32 allowance is 64 - min(U, 32). Each of 40 sites asks for four mailboxes, below its
    // own /48 allowance of 8 whatever U is, so the /32 level alone refuses.
    for (held, expected) in [(0, 64), (16, 48), (32, 32), (50, 32), (1_000, 32)] {
        let mut share = PrefixShare::after_restart(held);
        let attempts: Vec<_> = (0..40)
            .flat_map(|site| (0..4).map(move |subnet| native(0, site, subnet)))
            .collect();
        let served = served(
            &mut share,
            &attempts,
            &default_caps(),
            &mut Mailboxes::default(),
        );
        assert_eq!(served, expected, "held {held}");
    }
}

#[test]
fn after_r_restarts_a_site_holds_at_most_its_share_plus_r_floors_and_an_allocation_four_times() {
    let caps = default_caps();
    let (mut held, mut ids) = (0_u64, Mailboxes::default());
    let mut site_total = 0;
    let mut allocation_total = 0;
    for restarts in 0..4_u64 {
        let mut share = PrefixShare::after_restart(held);
        let one_site: Vec<_> = (0..40).map(|subnet| native(0, 1, subnet)).collect();
        let site_taken = served(&mut share, &one_site, &caps, &mut ids);
        site_total += site_taken as u64;
        let other_sites: Vec<_> = (2..42).map(|site| native(0, site, 0)).collect();
        let more = served(&mut share, &other_sites, &caps, &mut ids);
        allocation_total += (site_taken + more) as u64;
        held += (site_taken + more) as u64;
        assert_eq!(site_total, 16 + 8 * restarts, "site, restart {restarts}");
        assert!(
            allocation_total <= 64 + 32 * restarts,
            "allocation {allocation_total}, restart {restarts}"
        );
    }
}
