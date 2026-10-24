// SPDX-License-Identifier: AGPL-3.0-only
//! The indexes behind the [`ChallengeBook`](super::ChallengeBook): every open
//! challenge, kept in step in four structures so that no operation scans the
//! book (spec §4.5).

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry},
    time::SystemTime,
};

use libp2p::PeerId;
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::ChallengePurpose};

/// One open challenge.
pub(super) struct Outstanding {
    /// What the challenge may be redeemed for (ADR 0021 §2.4).
    pub(super) purpose: ChallengePurpose,
    /// The mailbox id or intro queue key the challenge is bound to.
    pub(super) subject: [u8; 32],
    pub(super) requested_by: PeerId,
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

/// How much of the book a peer holds: its open count and, to break a tie,
/// the issue position of its oldest challenge (reversed, so that the peer
/// whose oldest challenge is *older* ranks higher).
type Load = (usize, Reverse<u64>);

/// The open challenges and the indexes over them. Invariant: `by_nonce`,
/// `by_age`, the sets of `per_peer` and `by_load` describe the same challenges;
/// a peer has an entry in `per_peer` and in `by_load` only while it holds one.
#[derive(Default)]
pub(super) struct BookState {
    next_sequence: u64,
    pub(super) by_nonce: HashMap<ChallengeNonce, Outstanding>,
    /// Open nonces from oldest to newest issue.
    by_age: BTreeMap<u64, ChallengeNonce>,
    /// Each requesting peer's open nonces from oldest to newest issue, keyed
    /// by sequence like `by_age`.
    pub(super) per_peer: HashMap<PeerId, BTreeMap<u64, ChallengeNonce>>,
    /// One [`Load`] per peer that holds a challenge. Its last element belongs
    /// to the peer that holds the most (fair share, spec §4.5); the sequence
    /// of its oldest challenge is unique, so no two peers share a key.
    by_load: BTreeSet<Load>,
}

impl BookState {
    /// The next position in issue order.
    pub(super) fn take_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        sequence
    }

    /// The rank of `peer`, or `None` when it holds nothing.
    fn load_of(&self, peer: &PeerId) -> Option<Load> {
        let own = self.per_peer.get(peer)?;
        let (&oldest, _) = own.first_key_value()?;
        Some((own.len(), Reverse(oldest)))
    }

    /// Replaces the rank a peer had before a change with the one it has now.
    fn rerank(&mut self, before: Option<Load>, after: Option<Load>) {
        if let Some(stale) = before {
            self.by_load.remove(&stale);
        }
        if let Some(fresh) = after {
            self.by_load.insert(fresh);
        }
    }

    pub(super) fn insert(&mut self, nonce: ChallengeNonce, challenge: Outstanding) {
        let peer = challenge.requested_by;
        let before = self.load_of(&peer);
        self.by_age.insert(challenge.sequence, nonce);
        self.per_peer
            .entry(peer)
            .or_default()
            .insert(challenge.sequence, nonce);
        self.by_nonce.insert(nonce, challenge);
        let after = self.load_of(&peer);
        self.rerank(before, after);
    }

    pub(super) fn remove(&mut self, nonce: &ChallengeNonce) -> Option<Outstanding> {
        let challenge = self.by_nonce.remove(nonce)?;
        let peer = challenge.requested_by;
        let before = self.load_of(&peer);
        self.by_age.remove(&challenge.sequence);
        if let Entry::Occupied(mut own) = self.per_peer.entry(peer) {
            own.get_mut().remove(&challenge.sequence);
            if own.get().is_empty() {
                own.remove();
            }
        }
        let after = self.load_of(&peer);
        self.rerank(before, after);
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

    /// Drops the oldest challenge of the peer that holds the most (among peers
    /// with the same count, the one whose oldest challenge is oldest). This is
    /// the eviction at the total limit: a flood is paid for by the peers that
    /// hold the most, and a peer with a single challenge is dropped only when
    /// every peer holds a single one. The cost is logarithmic in the number
    /// of peers.
    pub(super) fn drop_heaviest_peers_oldest(&mut self) {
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

    /// Whether the four indexes agree (used by tests).
    #[cfg(test)]
    pub(super) fn is_consistent(&self) -> bool {
        let in_sets: usize = self.per_peer.values().map(BTreeMap::len).sum();
        self.by_age.len() == self.by_nonce.len()
            && in_sets == self.by_nonce.len()
            && self.by_load.len() == self.per_peer.len()
            && self.per_peer.keys().all(|peer| {
                self.load_of(peer)
                    .is_some_and(|k| self.by_load.contains(&k))
            })
    }
}
