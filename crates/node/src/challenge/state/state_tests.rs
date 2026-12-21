// SPDX-License-Identifier: AGPL-3.0-only
//! The level indexes of the challenge book: the order of the levels, what each
//! index holds at its bound, and that every index stays in step with the open
//! challenges through issue, redemption, expiry and the drops of a full group.

use std::{
    net::{IpAddr, Ipv6Addr},
    time::{Duration, UNIX_EPOCH},
};

use super::*;
use crate::challenge::test_prefixes;

/// The keys of the native source `2a00:<allocation>:<site>:<subnet>::1` with a base
/// prefix of `ipv6_bits`; `subnet` is the fourth group of the address.
fn native(ipv6_bits: u8, allocation: u16, site: u16, subnet: u16) -> SourceKeys {
    let address = Ipv6Addr::new(0x2a00, allocation, site, subnet, 0, 0, 0, 1);
    keys_of(ipv6_bits, IpAddr::V6(address))
}

fn keys_of(ipv6_bits: u8, address: IpAddr) -> SourceKeys {
    test_prefixes(ipv6_bits).keys_of_ip(address)
}

/// Opens one challenge counted under `source`, as the book does after it made room.
fn open_at(state: &mut BookState, source: SourceKeys) -> ChallengeNonce {
    open(state, Some(source))
}

fn open(state: &mut BookState, source: Option<SourceKeys>) -> ChallengeNonce {
    let sequence = state.take_sequence();
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&sequence.to_be_bytes());
    let nonce = ChallengeNonce::new(bytes);
    state.insert(
        nonce,
        Outstanding {
            purpose: ChallengePurpose::MailboxRead,
            subject: [0; 32],
            requested_by: PeerId::random(),
            source,
            issued_at: UNIX_EPOCH,
            expires_at: UNIX_EPOCH + Duration::from_secs(30),
            sequence,
        },
    );
    nonce
}

/// How many entries each level's groups hold, in the order base, `/48`, `/32`.
fn entries(state: &BookState) -> [usize; 3] {
    state.groups.each_ref().map(HashMap::len)
}

impl BookState {
    /// Whether every index describes the same open challenges, with no empty entry:
    /// the sets of each level hold exactly the challenges that have a key at the
    /// level, and the load indexes equal the ones recomputed from the groups.
    pub(in crate::challenge) fn is_consistent(&self) -> bool {
        self.sets_agree() && self.loads_agree()
    }

    fn sets_agree(&self) -> bool {
        let open = self.by_nonce.len();
        let in_peer_sets: usize = self.per_peer.values().map(BTreeMap::len).sum();
        let peers_agree = self.by_age.len() == open
            && in_peer_sets == open
            && self.per_peer.values().all(|own| !own.is_empty());
        let levels_agree = Level::ALL.into_iter().all(|level| {
            let groups = &self.groups[level.index()];
            let held: usize = groups.values().map(BTreeMap::len).sum();
            let keyed = self
                .by_nonce
                .values()
                .filter(|challenge| self.chain(challenge.source).iter().any(|c| c.0 == level))
                .count();
            let points_back = groups.values().all(|own| {
                !own.is_empty()
                    && own.iter().all(|(sequence, nonce)| {
                        self.by_nonce
                            .get(nonce)
                            .is_some_and(|challenge| challenge.sequence == *sequence)
                    })
            });
            held == keyed && points_back
        });
        peers_agree && levels_agree
    }

    fn loads_agree(&self) -> bool {
        let base_loads: BTreeSet<Load> = self.groups[Level::Base.index()]
            .keys()
            .filter_map(|&group| self.load_of(Level::Base, group))
            .collect();
        let mut children: [HashMap<Group, BTreeSet<Load>>; 3] = Default::default();
        for challenge in self.by_nonce.values() {
            for pair in self.chain(challenge.source).windows(2) {
                let ((child_level, child), (parent_level, parent)) = (pair[0], pair[1]);
                let load = self.load_of(child_level, child);
                children[parent_level.index()]
                    .entry(parent)
                    .or_default()
                    .extend(load);
            }
        }
        self.by_load == base_loads && self.children == children
    }
}

#[test]
fn the_levels_are_ordered_from_the_finest_key_to_the_coarsest_for_every_base_length() {
    use Level::{Allocation, Base, Site};
    let cases = [
        (64, [Base, Site, Allocation]),
        (56, [Base, Site, Allocation]),
        (49, [Base, Site, Allocation]),
        (48, [Base, Site, Allocation]),
        (40, [Site, Base, Allocation]),
        (33, [Site, Base, Allocation]),
        (32, [Site, Base, Allocation]),
        (24, [Site, Allocation, Base]),
    ];
    for (bits, expected) in cases {
        assert_eq!(levels_finest_first(bits), expected, "base of {bits} bits");
    }
}

#[test]
fn the_site_and_allocation_bits_are_the_cut_the_source_keys_make() {
    let address: Ipv6Addr = "2a00:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
    let keys = keys_of(56, IpAddr::V6(address));
    let cut =
        |bits: u8| SourcePrefix::V6(u128::from(address) & (u128::MAX << (128 - u32::from(bits))));
    assert_eq!(keys.site, Some(cut(IPV6_SITE_PREFIX_BITS)));
    assert_eq!(keys.allocation, Some(cut(IPV6_ALLOCATION_PREFIX_BITS)));
}

#[test]
fn a_prefix_is_not_printed_when_a_group_is_debug_printed() {
    let group = Group::of_base(Some(SourcePrefix::V6(0x2a00 << 112)));
    assert_eq!(format!("{group:?}"), "Prefix(SourcePrefix::V6(<redacted>))");
}

#[test]
fn an_ipv4_source_and_a_source_with_no_ip_are_counted_at_the_base_level_alone() {
    let mut state = BookState::new(test_prefixes(56));
    let v4 = keys_of(56, "203.0.113.7".parse().unwrap());
    open_at(&mut state, v4);
    open(&mut state, None);
    open(&mut state, None);
    assert_eq!(entries(&state), [2, 0, 0]);
    assert!(state.children.iter().all(HashMap::is_empty));
    assert!(state.is_consistent());
}

/// Fills `state` with `count` challenges, each from its own base prefix, site and
/// allocation: the most entries every index can hold for `count` open challenges.
fn fill_every_level(state: &mut BookState, count: u16) {
    for number in 0..count {
        open_at(state, native(56, number, 0, 0));
    }
}

#[test]
fn every_level_index_holds_at_most_as_many_entries_as_the_base_index_at_its_bound() {
    const BOUND: u16 = 6;
    let mut state = BookState::new(test_prefixes(56));
    fill_every_level(&mut state, BOUND);
    // The bound: one challenge per allocation, so every index has one entry each.
    assert_eq!(entries(&state), [6, 6, 6]);
    open_at(&mut state, native(56, 0, 0, 0x0100));
    open_at(&mut state, native(56, 0, 1, 0));
    let [base, site, allocation] = entries(&state);
    assert_eq!([base, site, allocation], [8, 7, 6]);
    assert!(site <= base && allocation <= base);
    assert!(
        entries(&state)
            .iter()
            .all(|&held| held <= state.by_nonce.len())
    );
    assert!(state.is_consistent());
}

#[test]
fn a_coarse_base_has_fewer_base_entries_but_no_index_exceeds_the_open_challenges() {
    let mut state = BookState::new(test_prefixes(40));
    // Four /48 of one /40: one base entry, four site entries.
    for site in 0..4 {
        open_at(&mut state, native(40, 1, site, 0));
    }
    assert_eq!(entries(&state), [1, 4, 1]);
    assert!(
        entries(&state)
            .iter()
            .all(|&held| held <= state.by_nonce.len())
    );
    assert!(state.is_consistent());
}

#[test]
fn removing_every_challenge_leaves_no_entry_in_any_index() {
    let mut state = BookState::new(test_prefixes(56));
    let nonces: Vec<_> = (0..5)
        .map(|number| open_at(&mut state, native(56, number % 2, number, 0)))
        .collect();
    for nonce in &nonces {
        assert!(state.remove(nonce).is_some());
        assert!(state.is_consistent());
    }
    assert_eq!(entries(&state), [0, 0, 0]);
    assert!(state.by_load.is_empty());
    assert!(state.children.iter().all(HashMap::is_empty));
}

/// A deterministic walk over many sources, issues, redemptions and drops: the
/// indexes agree after every step and no index holds more entries than the book
/// holds challenges.
#[test]
fn the_indexes_stay_in_step_through_a_long_mixed_walk_at_every_base_length() {
    for bits in [24, 40, 48, 56, 64] {
        let caps = LevelCaps::from_share(2, Some(20));
        let mut state = BookState::new(test_prefixes(bits));
        let mut seed = 0x9e37_79b9_u32;
        let mut open_nonces: Vec<ChallengeNonce> = Vec::new();
        for step in 0..400 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let pick = seed >> 16;
            if pick.is_multiple_of(4) && !open_nonces.is_empty() {
                let nonce =
                    open_nonces.swap_remove(usize::try_from(pick).unwrap() % open_nonces.len());
                state.remove(&nonce);
            } else {
                let source = match pick % 7 {
                    0 => None,
                    1 => Some(keys_of(
                        bits,
                        IpAddr::from([203, 0, 113, u8::try_from(pick % 200).unwrap()]),
                    )),
                    _ => Some(native(
                        bits,
                        u16::try_from(pick % 3).unwrap(),
                        u16::try_from(pick % 5).unwrap(),
                        u16::try_from(pick % 11).unwrap() << 4,
                    )),
                };
                state.make_room_in_groups(source, &caps);
                if state.by_nonce.len() >= 20 {
                    state.drop_heaviest_sources_oldest();
                }
                open_nonces.push(open(&mut state, source));
                open_nonces.retain(|nonce| state.by_nonce.contains_key(nonce));
            }
            assert!(state.is_consistent(), "bits {bits}, step {step}");
            assert!(state.by_nonce.len() <= 20);
            for level in Level::ALL {
                let cap = usize::try_from(caps.of(level)).unwrap();
                let fullest = state.groups[level.index()]
                    .values()
                    .map(BTreeMap::len)
                    .max();
                assert!(
                    fullest.unwrap_or(0) <= cap,
                    "bits {bits}, step {step}, {level:?}"
                );
            }
            assert!(
                entries(&state)
                    .iter()
                    .all(|&held| held <= state.by_nonce.len())
            );
        }
    }
}
