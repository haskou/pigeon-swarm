// SPDX-License-Identifier: AGPL-3.0-only
//! The indexes behind the [`ChallengeBook`](super::ChallengeBook): every open
//! challenge, kept in step in the same structures so that no operation scans the
//! book (spec §4.5).
//!
//! A challenge is counted in one group per level of its source: the base prefix,
//! and for a native IPv6 source its `/48` and `/32` too (ADR 0021 section 2.0,
//! "IPv6 levels"). Each level holds the open nonces of a group oldest first, and
//! each level that has a finer level below it holds, per group, a load index of
//! the groups of that finer level, so a full group finds the child that holds the
//! most without a scan. A group, and an index entry, exists only while it holds a
//! challenge, so no index has more entries than the book has challenges. A prefix
//! is held in memory only and never printed (ADR 0014 section 2.7).

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry},
    time::SystemTime,
};

use libp2p::PeerId;
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::ChallengePurpose};

use crate::connection_gate::{
    IPV6_ALLOCATION_PREFIX_BITS, IPV6_SITE_PREFIX_BITS, Level, LevelCaps, PrefixLengths,
    SourceKeys, SourcePrefix, prefix_at,
};

#[cfg(test)]
mod state_tests;

/// The key of one group at one level: a source prefix, or the one shared key of a
/// connection that has no IP source (never exempt).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Group {
    /// A connection with no IP address; counted at the base level only.
    Unknown,
    /// The prefix of the connection at the level.
    Prefix(SourcePrefix),
}

impl Group {
    /// The base-level group of a source that is a single prefix, or no source.
    pub(super) const fn of_base(source: Option<SourcePrefix>) -> Self {
        match source {
            Some(prefix) => Self::Prefix(prefix),
            None => Self::Unknown,
        }
    }
}

/// The levels from the finest key to the coarsest, for a base prefix of
/// `ipv6_bits`: more bits is finer, and the base is the finer one of two levels
/// with equal bits, so the groups of each level nest in the next one.
fn levels_finest_first(ipv6_bits: u8) -> [Level; 3] {
    let bits = |level| match level {
        Level::Base => ipv6_bits,
        Level::Site => IPV6_SITE_PREFIX_BITS,
        Level::Allocation => IPV6_ALLOCATION_PREFIX_BITS,
    };
    let mut order = Level::ALL;
    order.sort_by_key(|&level| (Reverse(bits(level)), level != Level::Base));
    order
}

/// One open challenge.
pub(super) struct Outstanding {
    /// What the challenge may be redeemed for (ADR 0021 §2.4).
    pub(super) purpose: ChallengePurpose,
    /// The mailbox id or intro queue key the challenge is bound to.
    pub(super) subject: [u8; 32],
    /// The peer the transport authenticated; redemption is bound to it.
    pub(super) requested_by: PeerId,
    /// The keys the fair share counts the challenge under; `None` for a
    /// connection with no IP source.
    pub(super) source: Option<SourceKeys>,
    pub(super) issued_at: SystemTime,
    pub(super) expires_at: SystemTime,
    /// Position in issue order, the key of [`BookState::by_age`].
    pub(super) sequence: u64,
}

impl Outstanding {
    /// A challenge is live from its issue time up to, not including, its
    /// expiry. Before the issue time means the clock went backwards.
    pub(super) fn is_live_at(&self, now: SystemTime) -> bool {
        self.issued_at <= now && now < self.expires_at
    }
}

/// How much of the book a group holds: its open count and, to break a tie, the
/// issue position of its oldest challenge (reversed, so that the group whose
/// oldest challenge is *older* ranks higher).
type Load = (usize, Reverse<u64>);

/// Open nonces of one group or peer, from oldest to newest issue.
type Nonces = BTreeMap<u64, ChallengeNonce>;

/// The groups of one source from the finest level to the coarsest, only the
/// levels the source has a key at.
type Chain = Vec<(Level, Group)>;

/// The open challenges and the indexes over them. Invariant: `by_nonce`,
/// `by_age`, the sets of `per_peer` and the sets of `groups` describe the same
/// challenges; `by_load` and `children` hold one [`Load`] per group, and a peer or
/// a group has an entry only while it holds a challenge.
pub(super) struct BookState {
    next_sequence: u64,
    /// The levels, finest first, for the configured base prefix.
    order: [Level; 3],
    pub(super) by_nonce: HashMap<ChallengeNonce, Outstanding>,
    /// Open nonces from oldest to newest issue.
    by_age: Nonces,
    /// Each requesting peer's open nonces from oldest to newest issue, keyed
    /// by sequence like `by_age`: the backstop count of one peer.
    pub(super) per_peer: HashMap<PeerId, Nonces>,
    /// Per level, each group's open nonces, indexed by [`Level::index`].
    groups: [HashMap<Group, Nonces>; 3],
    /// One [`Load`] per base-level group. Its last element belongs to the group
    /// that holds the most (fair share, ADR 0018 section 5); the sequence of its
    /// oldest challenge is unique, so no two groups share a key.
    by_load: BTreeSet<Load>,
    /// Per level (indexed by [`Level::index`]) and group, the [`Load`] of every
    /// group of the next finer level inside it: the heaviest child is the last.
    children: [HashMap<Group, BTreeSet<Load>>; 3],
}

impl BookState {
    /// An empty book whose levels are ordered for the IPv6 base prefix of `prefixes`.
    pub(super) fn new(prefixes: PrefixLengths) -> Self {
        Self {
            next_sequence: 0,
            order: levels_finest_first(prefixes.ipv6_bits()),
            by_nonce: HashMap::new(),
            by_age: Nonces::new(),
            per_peer: HashMap::new(),
            groups: Default::default(),
            by_load: BTreeSet::new(),
            children: Default::default(),
        }
    }

    /// The next position in issue order.
    pub(super) fn take_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        sequence
    }

    /// The groups `source` is counted in, finest level first.
    fn chain(&self, source: Option<SourceKeys>) -> Chain {
        let Some(keys) = source else {
            return vec![(Level::Base, Group::Unknown)];
        };
        self.order
            .iter()
            .filter_map(|&level| prefix_at(keys, level).map(|p| (level, Group::Prefix(p))))
            .collect()
    }

    /// The rank of a group, or `None` when it holds nothing.
    fn load_of(&self, level: Level, group: Group) -> Option<Load> {
        let own = self.groups[level.index()].get(&group)?;
        let (&oldest, _) = own.first_key_value()?;
        Some((own.len(), Reverse(oldest)))
    }

    /// Runs `apply`, which adds or removes one challenge of the groups in
    /// `chain`, and brings the load indexes of those groups back in step.
    fn change(&mut self, chain: &[(Level, Group)], apply: impl FnOnce(&mut Self)) {
        let before: Vec<Option<Load>> = chain
            .iter()
            .map(|&(level, group)| self.load_of(level, group))
            .collect();
        apply(self);
        for (index, (&(level, group), before)) in chain.iter().zip(before).enumerate() {
            let after = self.load_of(level, group);
            self.rerank(level, chain.get(index + 1).copied(), before, after);
        }
    }

    /// Replaces the rank a group had with the one it has now: in the node-wide
    /// index when it is a base group, and in the index of its parent group.
    fn rerank(
        &mut self,
        level: Level,
        parent: Option<(Level, Group)>,
        before: Option<Load>,
        after: Option<Load>,
    ) {
        if level == Level::Base {
            swap_load(&mut self.by_load, before, after);
        }
        let Some((parent_level, parent_group)) = parent else {
            return;
        };
        let parents = &mut self.children[parent_level.index()];
        let loads = parents.entry(parent_group).or_default();
        swap_load(loads, before, after);
        if loads.is_empty() {
            parents.remove(&parent_group);
        }
    }

    pub(super) fn insert(&mut self, nonce: ChallengeNonce, challenge: Outstanding) {
        let chain = self.chain(challenge.source);
        let (peer, sequence) = (challenge.requested_by, challenge.sequence);
        self.change(&chain, |state| {
            state.by_age.insert(sequence, nonce);
            state
                .per_peer
                .entry(peer)
                .or_default()
                .insert(sequence, nonce);
            for &(level, group) in &chain {
                state.groups[level.index()]
                    .entry(group)
                    .or_default()
                    .insert(sequence, nonce);
            }
            state.by_nonce.insert(nonce, challenge);
        });
    }

    pub(super) fn remove(&mut self, nonce: &ChallengeNonce) -> Option<Outstanding> {
        let challenge = self.by_nonce.remove(nonce)?;
        let chain = self.chain(challenge.source);
        let (peer, sequence) = (challenge.requested_by, challenge.sequence);
        self.change(&chain, |state| {
            state.by_age.remove(&sequence);
            if let Entry::Occupied(mut own) = state.per_peer.entry(peer) {
                own.get_mut().remove(&sequence);
                if own.get().is_empty() {
                    own.remove();
                }
            }
            for &(level, group) in &chain {
                if let Entry::Occupied(mut own) = state.groups[level.index()].entry(group) {
                    own.get_mut().remove(&sequence);
                    if own.get().is_empty() {
                        own.remove();
                    }
                }
            }
        });
        Some(challenge)
    }

    /// Drops challenges that are no longer live, oldest first. Stops at the
    /// first live one: issue order is expiry order while the clock is steady.
    pub(super) fn purge_dead(&mut self, now: SystemTime) {
        while let Some(&nonce) = self.by_age.values().next() {
            let live = self
                .by_nonce
                .get(&nonce)
                .is_some_and(|challenge| challenge.is_live_at(now));
            if live {
                break;
            }
            self.remove(&nonce);
        }
    }

    /// Open challenges of `peer`, in constant time.
    pub(super) fn count_for(&self, peer: &PeerId) -> usize {
        self.per_peer.get(peer).map_or(0, BTreeMap::len)
    }

    /// Open challenges of one group, in constant time.
    pub(super) fn count_of(&self, level: Level, group: Group) -> usize {
        self.groups[level.index()]
            .get(&group)
            .map_or(0, BTreeMap::len)
    }

    /// Makes room for one challenge of `source` in every group that is at its cap
    /// in `caps`, finest level first. A full group loses one challenge, and only
    /// inside itself: at the finest level of the source its own oldest, at a coarser
    /// level the oldest challenge of the child group that holds the most (among
    /// children with the same count, the one whose oldest challenge is oldest). A
    /// drop frees every level that counted it, so each coarser level is read again
    /// after the finer ones (ADR 0021 section 2.0, "IPv6 levels"). Each step reads
    /// an index, never the open challenges.
    pub(super) fn make_room_in_groups(&mut self, source: Option<SourceKeys>, caps: &LevelCaps) {
        let chain = self.chain(source);
        for (rank, &(level, group)) in chain.iter().enumerate() {
            let cap = usize::try_from(caps.of(level)).unwrap_or(usize::MAX);
            if self.count_of(level, group) >= cap {
                self.drop_inside(level, group, rank > 0);
            }
        }
    }

    /// Drops one challenge inside the group: the oldest of the heaviest child group
    /// when `has_children`, else the oldest of the group itself.
    fn drop_inside(&mut self, level: Level, group: Group, has_children: bool) {
        let oldest = if has_children {
            self.children[level.index()]
                .get(&group)
                .and_then(BTreeSet::last)
                .map(|&(_, Reverse(oldest))| oldest)
        } else {
            self.groups[level.index()]
                .get(&group)
                .and_then(|own| own.keys().next().copied())
        };
        if let Some(&nonce) = oldest.and_then(|sequence| self.by_age.get(&sequence)) {
            self.remove(&nonce);
        }
    }

    /// Drops the oldest challenge of the base group that holds the most (among
    /// groups with the same count, the one whose oldest challenge is oldest). This
    /// is the eviction at the total limit: a flood is paid for by the groups that
    /// hold the most, whatever the number of peer ids they use, and a group with a
    /// single challenge is dropped only when every group holds a single one. The
    /// cost is logarithmic in the number of groups.
    pub(super) fn drop_heaviest_sources_oldest(&mut self) {
        let Some(&(_, Reverse(oldest))) = self.by_load.last() else {
            return;
        };
        if let Some(&nonce) = self.by_age.get(&oldest) {
            self.remove(&nonce);
        }
    }

    /// Drops the oldest open challenge of `peer` by reading the first entry
    /// of its own set; the cost does not depend on other peers' challenges.
    pub(super) fn drop_oldest_of(&mut self, peer: &PeerId) {
        let oldest = self
            .per_peer
            .get(peer)
            .and_then(|own| own.values().next().copied());
        if let Some(nonce) = oldest {
            self.remove(&nonce);
        }
    }
}

/// Replaces `before` with `after` in an index of loads.
fn swap_load(index: &mut BTreeSet<Load>, before: Option<Load>, after: Option<Load>) {
    if let Some(stale) = before {
        index.remove(&stale);
    }
    if let Some(fresh) = after {
        index.insert(fresh);
    }
}
