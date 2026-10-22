// SPDX-License-Identifier: AGPL-3.0-only
//! The challenges this node has issued and not yet seen answered.
//!
//! Reading a mailbox needs a signature over a nonce that the node issued
//! (spec §4.5). The [`ChallengeBook`] is what makes that nonce *one-time*:
//!
//! - **Single use.** [`ChallengeBook::redeem`] removes the nonce whether or not
//!   the rest of the proof turns out valid, so a nonce can be tried once.
//! - **Bound to the requesting peer.** Only the peer a challenge was issued to
//!   can redeem it. Another peer's attempt is refused without touching the
//!   challenge, so a leaked nonce can neither be used nor burned by a thief.
//! - **Expiry.** A nonce is good for [`ChallengeLimits::ttl`]. The time comes
//!   from the injected [`Clock`]; a clock that moves backwards expires the
//!   challenges it passed instead of extending them.
//! - **Bounded, not flood-proof.** At most [`ChallengeLimits::max_outstanding`]
//!   in total and [`ChallengeLimits::max_per_peer`] per requesting peer. The
//!   per-peer limit means one peer can only displace *its own* challenges. At
//!   the total limit the oldest entry is dropped *whatever its age*, so an
//!   attacker with fresh peer ids can displace anyone's challenge: about
//!   `max_outstanding / max_per_peer` free identities (4096 with the defaults)
//!   or `max_outstanding / ttl` requests per second (about 2185 with the
//!   defaults) are enough. New readers are never locked out, but readers can
//!   be made to ask again. Real mitigation is card PS-128.
//! - **Nonce, never signature, is the key.** `XEdDSA` signatures are randomized
//!   and malleable, so one valid proof has many byte-different forms; the book
//!   never sees signature bytes.
//! - **Cost.** Issuing never scans the book. Besides the global issue order
//!   the book keeps, per requesting peer, its own ordered set of open
//!   challenges. A peer's count is that set's length and its oldest challenge
//!   is the set's first entry, so the per-peer check and the per-peer eviction
//!   cost O(log `max_per_peer`) however many challenges other peers hold. Redeem,
//!   the expiry sweep and eviction update both structures together.
//!
//! The book lives in memory on purpose: a node restart invalidates every open
//! challenge and readers simply ask again.

use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime},
};

use libp2p::PeerId;
use pigeon_crypto::clock::Clock;
use pigeon_proto::{
    challenge::{CHALLENGE_NONCE_BYTES, ChallengeNonce},
    mailbox::MailboxId,
};

use crate::nonce_source::{NonceSource, SystemNonceSource};

/// How many times a freshly drawn nonce may collide with an open one before
/// the issue is refused. A collision of 256-bit values means a broken random
/// source, so more than a couple of tries would only hide the failure.
const NONCE_DRAW_ATTEMPTS: usize = 3;

/// The book cannot be built with the given limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChallengeSetupError {
    /// Adding the time to live to the current time overflows the clock's range,
    /// so no challenge could ever get an expiry time. Refused at startup
    /// instead of denying every read later.
    #[error("challenge time to live of {ttl:?} overflows the system clock range")]
    TtlOverflowsClock {
        /// The configured time to live.
        ttl: Duration,
    },
}

/// Limits of a [`ChallengeBook`]. They come from the validated node
/// configuration, which caps `ttl` at 300 s and `max_outstanding` at 262144
/// (user decision of 2026-10-22, spec §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeLimits {
    /// How long a challenge stays valid after it is issued.
    pub ttl: Duration,
    /// Most challenges open at once, over all peers.
    pub max_outstanding: usize,
    /// Most challenges open at once for one requesting peer.
    pub max_per_peer: usize,
}

/// One open challenge.
struct Outstanding {
    mailbox_id: MailboxId,
    requested_by: PeerId,
    issued_at: SystemTime,
    expires_at: SystemTime,
    /// Position in issue order, the key of [`BookState::by_age`].
    sequence: u64,
}

impl Outstanding {
    /// A challenge is live from its issue time up to, not including, its
    /// expiry. Before the issue time means the clock went backwards.
    fn is_live_at(&self, now: SystemTime) -> bool {
        self.issued_at <= now && now < self.expires_at
    }
}

#[derive(Default)]
struct BookState {
    next_sequence: u64,
    by_nonce: HashMap<ChallengeNonce, Outstanding>,
    /// Open nonces from oldest to newest issue.
    by_age: BTreeMap<u64, ChallengeNonce>,
    /// Each requesting peer's open nonces from oldest to newest issue, keyed
    /// by sequence like `by_age`. Invariant: a peer has an entry only while it
    /// has an open challenge, and the sets together hold exactly `by_nonce`.
    per_peer: HashMap<PeerId, BTreeMap<u64, ChallengeNonce>>,
}

impl BookState {
    /// The next position in issue order.
    fn take_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        sequence
    }

    fn insert(&mut self, nonce: ChallengeNonce, challenge: Outstanding) {
        self.by_age.insert(challenge.sequence, nonce);
        self.per_peer
            .entry(challenge.requested_by)
            .or_default()
            .insert(challenge.sequence, nonce);
        self.by_nonce.insert(nonce, challenge);
    }

    fn remove(&mut self, nonce: &ChallengeNonce) -> Option<Outstanding> {
        let challenge = self.by_nonce.remove(nonce)?;
        self.by_age.remove(&challenge.sequence);
        if let Entry::Occupied(mut own) = self.per_peer.entry(challenge.requested_by) {
            own.get_mut().remove(&challenge.sequence);
            if own.get().is_empty() {
                own.remove();
            }
        }
        Some(challenge)
    }

    /// Drops challenges that are no longer live, oldest first. Stops at the
    /// first live one: issue order is expiry order while the clock is steady.
    fn purge_dead(&mut self, now: SystemTime) {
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
    fn count_for(&self, peer: &PeerId) -> usize {
        self.per_peer.get(peer).map_or(0, BTreeMap::len)
    }

    fn drop_oldest(&mut self) {
        if let Some(&nonce) = self.by_age.values().next() {
            self.remove(&nonce);
        }
    }

    /// Drops the oldest open challenge of `peer` by reading the first entry
    /// of its own set; the cost does not depend on other peers' challenges.
    fn drop_oldest_of(&mut self, peer: &PeerId) {
        let oldest = self
            .per_peer
            .get(peer)
            .and_then(|own| own.values().next().copied());
        if let Some(nonce) = oldest {
            self.remove(&nonce);
        }
    }
}

/// The open challenges of one node. See the module documentation.
pub struct ChallengeBook {
    limits: ChallengeLimits,
    clock: Arc<dyn Clock>,
    nonce_source: Arc<dyn NonceSource>,
    state: Mutex<BookState>,
}

impl ChallengeBook {
    /// An empty book that reads the time from `clock` and draws nonces from
    /// the operating-system random source.
    ///
    /// # Errors
    /// [`ChallengeSetupError::TtlOverflowsClock`] when `limits.ttl` added to
    /// the current time does not fit the clock's range.
    pub fn new(
        limits: ChallengeLimits,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ChallengeSetupError> {
        Self::with_nonce_source(limits, clock, Arc::new(SystemNonceSource))
    }

    /// Like [`ChallengeBook::new`] with an explicit nonce source (tests inject
    /// a failing one).
    ///
    /// # Errors
    /// As [`ChallengeBook::new`].
    pub fn with_nonce_source(
        limits: ChallengeLimits,
        clock: Arc<dyn Clock>,
        nonce_source: Arc<dyn NonceSource>,
    ) -> Result<Self, ChallengeSetupError> {
        if clock.now().checked_add(limits.ttl).is_none() {
            return Err(ChallengeSetupError::TtlOverflowsClock { ttl: limits.ttl });
        }
        Ok(Self {
            limits,
            clock,
            nonce_source,
            state: Mutex::new(BookState::default()),
        })
    }

    fn state(&self) -> MutexGuard<'_, BookState> {
        // Every change is a few map operations that keep the two maps in step;
        // a panic in between is not reachable from this module's code.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issues a fresh nonce for `mailbox_id` to `requester`, making room by
    /// dropping the oldest challenges when a limit is reached.
    ///
    /// The mailbox does not have to exist: every mailbox id gets a challenge,
    /// so issuing reveals nothing about which mailboxes are registered.
    ///
    /// Returns `None`, and leaves every open challenge in place, when the
    /// limits allow no challenge at all, the expiry time does not fit, the
    /// random source fails (logged, no bytes), or it repeats itself.
    pub fn issue(&self, mailbox_id: &MailboxId, requester: &PeerId) -> Option<ChallengeNonce> {
        if self.limits.max_outstanding == 0 || self.limits.max_per_peer == 0 {
            return None;
        }
        let now = self.clock.now();
        let expires_at = now.checked_add(self.limits.ttl)?;
        let mut state = self.state();
        state.purge_dead(now);
        // Drawn before anything is evicted: a failing source changes nothing.
        let nonce = self.draw_unused_nonce(&state)?;
        // One step each is enough: the counts never exceed the limits, so at
        // most one challenge is over by the time the new one goes in.
        if state.count_for(requester) >= self.limits.max_per_peer {
            state.drop_oldest_of(requester);
        }
        if state.by_nonce.len() >= self.limits.max_outstanding {
            state.drop_oldest();
        }
        let sequence = state.take_sequence();
        state.insert(
            nonce,
            Outstanding {
                mailbox_id: *mailbox_id,
                requested_by: *requester,
                issued_at: now,
                expires_at,
                sequence,
            },
        );
        Some(nonce)
    }

    /// A nonce from the source that no open challenge uses, or `None` when the
    /// source fails or keeps repeating open nonces.
    fn draw_unused_nonce(&self, state: &BookState) -> Option<ChallengeNonce> {
        for _ in 0..NONCE_DRAW_ATTEMPTS {
            let mut bytes = [0_u8; CHALLENGE_NONCE_BYTES];
            if let Err(err) = self.nonce_source.fill(&mut bytes) {
                tracing::error!(%err, "cannot draw a challenge nonce; no challenge issued");
                return None;
            }
            let nonce = ChallengeNonce::new(bytes);
            if !state.by_nonce.contains_key(&nonce) {
                return Some(nonce);
            }
        }
        None
    }

    /// Spends `nonce`: returns whether it was open, unexpired and issued to
    /// `requester` for `mailbox_id`.
    ///
    /// `requester` is the peer the transport authenticated for the request,
    /// never an id read from the message. A nonce issued to another peer is
    /// refused and **left in place**: spending it would let anyone who learns
    /// a nonce burn the owner's challenge. From the right peer, the nonce is
    /// removed whatever the outcome (wrong mailbox, expired), so the owner can
    /// try it exactly once.
    pub fn redeem(
        &self,
        nonce: &ChallengeNonce,
        mailbox_id: &MailboxId,
        requester: &PeerId,
    ) -> bool {
        let now = self.clock.now();
        let mut state = self.state();
        // A read-only check first: an unknown nonce and another peer's nonce
        // get the same refusal and change nothing.
        if state
            .by_nonce
            .get(nonce)
            .is_none_or(|challenge| challenge.requested_by != *requester)
        {
            return false;
        }
        state.remove(nonce).is_some_and(|challenge| {
            challenge.mailbox_id == *mailbox_id && challenge.is_live_at(now)
        })
    }

    /// How many challenges are open (live or not yet purged).
    #[must_use]
    pub fn open_challenges(&self) -> usize {
        self.state().by_nonce.len()
    }

    /// How many challenges `peer` has open (live or not yet purged).
    #[must_use]
    pub fn open_challenges_for(&self, peer: &PeerId) -> usize {
        self.state().count_for(peer)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use super::*;
    use crate::nonce_source::NonceSourceError;
    use pigeon_platform::clock::ManualClock;

    const LIMITS: ChallengeLimits = ChallengeLimits {
        ttl: Duration::from_secs(30),
        max_outstanding: 4,
        max_per_peer: 2,
    };

    fn book() -> (Arc<ManualClock>, ChallengeBook) {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        (clock.clone(), ChallengeBook::new(LIMITS, clock).unwrap())
    }

    fn mailbox(n: u8) -> MailboxId {
        MailboxId::new([n; 32])
    }

    #[test]
    fn a_challenge_is_redeemed_once_for_its_mailbox() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(&mailbox(1), &peer).unwrap();
        assert!(book.redeem(&nonce, &mailbox(1), &peer));
        assert!(
            !book.redeem(&nonce, &mailbox(1), &peer),
            "second use must fail"
        );
        assert_eq!(book.open_challenges(), 0);
    }

    #[test]
    fn a_challenge_cannot_be_redeemed_by_another_peer_and_stays_open_for_its_owner() {
        let (_clock, book) = book();
        let (owner, thief) = (PeerId::random(), PeerId::random());
        let nonce = book.issue(&mailbox(1), &owner).unwrap();
        assert!(!book.redeem(&nonce, &mailbox(1), &thief));
        assert_eq!(book.open_challenges(), 1, "the thief did not spend it");
        assert_eq!(book.open_challenges_for(&owner), 1);
        assert!(book.redeem(&nonce, &mailbox(1), &owner));
    }

    #[test]
    fn two_issues_give_different_nonces() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let first = book.issue(&mailbox(1), &peer).unwrap();
        let second = book.issue(&mailbox(1), &peer).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn a_nonce_that_was_never_issued_is_refused() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        assert!(!book.redeem(&ChallengeNonce::new([9; 32]), &mailbox(1), &peer));
    }

    #[test]
    fn a_challenge_for_one_mailbox_is_refused_for_another_and_is_spent() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(&mailbox(1), &peer).unwrap();
        assert!(!book.redeem(&nonce, &mailbox(2), &peer));
        assert!(
            !book.redeem(&nonce, &mailbox(1), &peer),
            "the failed try spent it"
        );
    }

    #[test]
    fn a_challenge_expires_exactly_at_the_ttl() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let valid = book.issue(&mailbox(1), &peer).unwrap();
        let expired = book.issue(&mailbox(1), &peer).unwrap();
        clock.advance(Duration::from_secs(30) - Duration::from_millis(1));
        assert!(book.redeem(&valid, &mailbox(1), &peer));
        clock.advance(Duration::from_millis(1));
        assert!(!book.redeem(&expired, &mailbox(1), &peer));
    }

    #[test]
    fn a_clock_that_goes_backwards_does_not_revive_or_extend_a_challenge() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(&mailbox(1), &peer).unwrap();
        clock.set_back(Duration::from_secs(5));
        assert!(!book.redeem(&nonce, &mailbox(1), &peer));
    }

    #[test]
    fn expired_challenges_are_purged_when_a_new_one_is_issued() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let _ = book.issue(&mailbox(1), &peer).unwrap();
        let _ = book.issue(&mailbox(1), &peer).unwrap();
        assert_eq!(book.open_challenges(), 2);
        clock.advance(Duration::from_secs(31));
        let _ = book.issue(&mailbox(1), &peer).unwrap();
        assert_eq!(book.open_challenges(), 1);
    }

    #[test]
    fn a_peer_over_its_limit_loses_its_own_oldest_challenge_only() {
        let (_clock, book) = book();
        let (flooder, reader) = (PeerId::random(), PeerId::random());
        let readers_nonce = book.issue(&mailbox(1), &reader).unwrap();
        let oldest = book.issue(&mailbox(1), &flooder).unwrap();
        let middle = book.issue(&mailbox(1), &flooder).unwrap();
        let newest = book.issue(&mailbox(1), &flooder).unwrap();
        assert!(!book.redeem(&oldest, &mailbox(1), &flooder), "dropped");
        assert!(book.redeem(&middle, &mailbox(1), &flooder));
        assert!(book.redeem(&newest, &mailbox(1), &flooder));
        assert!(
            book.redeem(&readers_nonce, &mailbox(1), &reader),
            "untouched"
        );
    }

    #[test]
    fn the_total_limit_drops_the_oldest_and_keeps_the_book_bounded() {
        let (_clock, book) = book();
        let issued: Vec<(PeerId, ChallengeNonce)> = (0..10)
            .map(|_| {
                let peer = PeerId::random();
                (peer, book.issue(&mailbox(1), &peer).unwrap())
            })
            .collect();
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        let (dropped, kept) = issued.split_at(issued.len() - LIMITS.max_outstanding);
        for (peer, nonce) in dropped {
            assert!(!book.redeem(nonce, &mailbox(1), peer));
        }
        for (peer, nonce) in kept {
            assert!(book.redeem(nonce, &mailbox(1), peer));
        }
    }

    #[test]
    fn per_peer_counts_follow_issue_redeem_expiry_and_eviction() {
        let (clock, book) = book();
        let (alice, bob) = (PeerId::random(), PeerId::random());
        let first = book.issue(&mailbox(1), &alice).unwrap();
        let _ = book.issue(&mailbox(1), &alice).unwrap();
        let _ = book.issue(&mailbox(1), &bob).unwrap();
        assert_eq!(
            (
                book.open_challenges_for(&alice),
                book.open_challenges_for(&bob)
            ),
            (2, 1)
        );
        // Redeem, successful or not, lowers the count once.
        assert!(book.redeem(&first, &mailbox(1), &alice));
        assert!(!book.redeem(&first, &mailbox(1), &alice));
        assert_eq!(book.open_challenges_for(&alice), 1);
        // Per-peer eviction keeps the peer at its limit.
        let _ = book.issue(&mailbox(1), &alice).unwrap();
        let _ = book.issue(&mailbox(1), &alice).unwrap();
        assert_eq!(book.open_challenges_for(&alice), LIMITS.max_per_peer);
        // Total eviction: carol fills the book to 4, then dave evicts the oldest
        // entry overall, which is bob's.
        let (carol, dave) = (PeerId::random(), PeerId::random());
        let _ = book.issue(&mailbox(1), &carol).unwrap();
        let _ = book.issue(&mailbox(1), &dave).unwrap();
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        assert_eq!(book.open_challenges_for(&alice), 2);
        assert_eq!(book.open_challenges_for(&bob), 0);
        // Expiry sweep empties every counter.
        clock.advance(Duration::from_secs(31));
        let erin = PeerId::random();
        let _ = book.issue(&mailbox(1), &erin).unwrap();
        for gone in [&alice, &bob, &carol, &dave] {
            assert_eq!(book.open_challenges_for(gone), 0);
        }
        assert_eq!(book.open_challenges_for(&erin), 1);
        let state = book.state();
        assert_eq!(state.per_peer.len(), 1, "no zero-count entries are kept");
        assert_eq!(
            state.per_peer.values().map(BTreeMap::len).sum::<usize>(),
            state.by_nonce.len()
        );
    }

    #[test]
    fn evicting_a_peers_oldest_reads_only_that_peers_set() {
        const OTHERS: usize = 200;
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let limits = ChallengeLimits {
            max_outstanding: OTHERS + 10,
            ..LIMITS
        };
        let book = ChallengeBook::new(limits, clock).unwrap();
        let flooder = PeerId::random();
        // Many other peers' challenges are older than every challenge of the flooder.
        for _ in 0..OTHERS {
            let _ = book.issue(&mailbox(1), &PeerId::random()).unwrap();
        }
        let oldest = book.issue(&mailbox(1), &flooder).unwrap();
        let newest = book.issue(&mailbox(1), &flooder).unwrap();
        let mut state = book.state();
        let flooder_set_len = state.per_peer.get(&flooder).map(BTreeMap::len);
        assert_eq!(flooder_set_len, Some(LIMITS.max_per_peer));
        // The peer's oldest is the first entry of its own set, not found by
        // walking the global order past the older entries of other peers.
        let first_of_own = state.per_peer[&flooder].values().next().copied();
        assert_eq!(first_of_own, Some(oldest));
        state.drop_oldest_of(&flooder);
        assert_eq!(state.count_for(&flooder), 1);
        assert_eq!(state.by_nonce.len(), OTHERS + 1);
        assert!(state.by_nonce.contains_key(&newest));
        assert!(!state.by_nonce.contains_key(&oldest));
    }

    #[test]
    fn limits_of_zero_issue_nothing() {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        for limits in [
            ChallengeLimits {
                max_outstanding: 0,
                ..LIMITS
            },
            ChallengeLimits {
                max_per_peer: 0,
                ..LIMITS
            },
        ] {
            let book = ChallengeBook::new(limits, clock.clone()).unwrap();
            assert_eq!(book.issue(&mailbox(1), &PeerId::random()), None);
        }
    }

    #[test]
    fn a_ttl_that_overflows_the_clock_fails_at_construction() {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let limits = ChallengeLimits {
            ttl: Duration::MAX,
            ..LIMITS
        };
        assert_eq!(
            ChallengeBook::new(limits, clock).err(),
            Some(ChallengeSetupError::TtlOverflowsClock { ttl: Duration::MAX })
        );
    }

    /// A source that can be switched to failing, and that records what it hands out.
    struct SwitchableSource {
        failing: AtomicBool,
        next_byte: AtomicU8,
    }

    impl NonceSource for SwitchableSource {
        fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(NonceSourceError);
            }
            *bytes = [self.next_byte.fetch_add(1, Ordering::SeqCst); CHALLENGE_NONCE_BYTES];
            Ok(())
        }
    }

    fn switchable_book() -> (Arc<SwitchableSource>, ChallengeBook) {
        let source = Arc::new(SwitchableSource {
            failing: AtomicBool::new(false),
            next_byte: AtomicU8::new(1),
        });
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let book = ChallengeBook::with_nonce_source(LIMITS, clock, source.clone()).unwrap();
        (source, book)
    }

    #[test]
    fn a_failing_random_source_issues_nothing_and_leaves_the_book_unchanged() {
        let (source, book) = switchable_book();
        // Fill the book to its total limit so that an eviction would be visible.
        let issued: Vec<(PeerId, ChallengeNonce)> = (0..LIMITS.max_outstanding)
            .map(|_| {
                let peer = PeerId::random();
                (peer, book.issue(&mailbox(1), &peer).unwrap())
            })
            .collect();
        source.failing.store(true, Ordering::SeqCst);
        assert_eq!(book.issue(&mailbox(1), &PeerId::random()), None);
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        // Every challenge issued before the failure is still good.
        for (peer, nonce) in &issued {
            assert!(book.redeem(nonce, &mailbox(1), peer));
        }
        // The source recovers: issuing works again.
        source.failing.store(false, Ordering::SeqCst);
        assert!(book.issue(&mailbox(1), &PeerId::random()).is_some());
    }

    #[test]
    fn a_failing_source_does_not_evict_a_peer_at_its_own_limit() {
        let (source, book) = switchable_book();
        let peer = PeerId::random();
        let first = book.issue(&mailbox(1), &peer).unwrap();
        let second = book.issue(&mailbox(1), &peer).unwrap();
        source.failing.store(true, Ordering::SeqCst);
        assert_eq!(book.issue(&mailbox(1), &peer), None);
        assert!(book.redeem(&first, &mailbox(1), &peer));
        assert!(book.redeem(&second, &mailbox(1), &peer));
    }

    #[test]
    fn a_source_that_keeps_repeating_an_open_nonce_issues_nothing() {
        struct Repeating;
        impl NonceSource for Repeating {
            fn fill(
                &self,
                bytes: &mut [u8; CHALLENGE_NONCE_BYTES],
            ) -> Result<(), NonceSourceError> {
                *bytes = [9; CHALLENGE_NONCE_BYTES];
                Ok(())
            }
        }
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let book = ChallengeBook::with_nonce_source(LIMITS, clock, Arc::new(Repeating)).unwrap();
        let peer = PeerId::random();
        assert!(book.issue(&mailbox(1), &peer).is_some());
        assert_eq!(book.issue(&mailbox(1), &peer), None);
        assert_eq!(book.open_challenges(), 1);
    }
}
