// SPDX-License-Identifier: AGPL-3.0-only
//! The challenges this node has issued and not yet seen answered.
//!
//! Reading a mailbox needs a signature over a nonce that the node issued
//! (spec §4.5). The [`ChallengeBook`] is what makes that nonce *one-time*:
//!
//! - **Single use.** [`ChallengeBook::redeem`] removes the nonce whether or not
//!   the rest of the proof turns out valid, so a nonce can be tried once.
//! - **Bound to a purpose.** Every entry carries the [`ChallengePurpose`] it was
//!   issued for, and a redemption matches the purpose, the subject, the nonce,
//!   the authenticated peer and the expiry together (ADR 0021 §2.4). A mailbox
//!   read nonce cannot admit an intro write and an intro ticket cannot read.
//!   [`ChallengeBook::issue`] (the `Challenge` request) refuses the intro
//!   ticket purpose; only [`ChallengeBook::issue_intro_ticket`] (`ReserveIntro`,
//!   after the intro limiter) issues one.
//! - **Bound to the requesting peer.** Only the peer a challenge was issued to
//!   can redeem it. Another peer's attempt is refused without touching the
//!   challenge, so a leaked nonce can neither be used nor burned by a thief.
//! - **Expiry.** A nonce is good for [`ChallengeLimits::ttl`]. The time comes
//!   from the injected [`Clock`]; a clock that moves backwards expires the
//!   challenges it passed instead of extending them.
//! - **Bounded, with a fair share.** At most
//!   [`ChallengeLimits::max_outstanding`] in total and
//!   [`ChallengeLimits::max_per_peer`] per requesting peer. The per-peer limit
//!   means one peer can only displace *its own* challenges. At the total limit
//!   the book drops the oldest challenge of the peer that holds the *most*
//!   (among peers with the same count, the one whose oldest challenge is
//!   oldest), not the oldest overall. A flood therefore pays for itself first.
//! - **The real bound.** Write `C` for `max_outstanding` and `T` for the time
//!   to live. A challenge leaves the book before `T` only (a) when its own
//!   peer passes `max_per_peer`, or (b) at the total limit, when its peer holds
//!   the most. A reader with one open challenge (the normal case) is therefore
//!   evicted only when *every* one of the `C` open challenges belongs to a
//!   different peer and its challenge is the oldest of them. That takes `C - 1`
//!   challenges from `C - 1` distinct authenticated identities, and they must
//!   all arrive inside the reader's own window: between the moment it gets its
//!   challenge and the moment it uses it (using it removes it). The window is
//!   at most `T`, and normally one round trip, so the flood needs at least
//!   `(C - 1) / window` fresh identities per second (about 2184 per second
//!   even for a whole `T` of 30 s, with the defaults). Peers that hold more
//!   than one challenge are dropped first, so an attacker cannot get by with
//!   fewer identities: before this rule `C / max_per_peer` identities (4096
//!   with the defaults) were enough.
//! - **What bounds the flood is not the connection limits.** They bound how
//!   many connections exist *at once* (`crate::connection_gate`), not how fast
//!   identities arrive: an identity can ask for its challenge and disconnect,
//!   and its challenge stays in the book. With 128 pending slots and a 20 ms
//!   handshake, about 6400 new identities per second can be set up. What
//!   bounds the flood is the request rate: each identity needs a request, a
//!   source prefix with `k` connection slots is served at most
//!   `k x (burst + rate x t)` requests over `t`, whatever its reconnects
//!   (`crate::request_limiter`), so reaching `C - 1` identities within a
//!   window takes `(C - 1) / (k x (burst + rate x window))` prefixes working
//!   in parallel. The book alone does not make a flood of that size harmless:
//!   readers whose challenge is dropped ask again, and new readers are never
//!   locked out.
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
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use libp2p::PeerId;
use pigeon_crypto::clock::Clock;
use pigeon_proto::{
    challenge::{CHALLENGE_NONCE_BYTES, ChallengeNonce},
    mailbox_v1::{ChallengePurpose, IntroQueueKey},
};

use crate::nonce_source::{NonceSource, SystemNonceSource};
use state::{BookState, Outstanding};

mod state;

/// How many times a freshly drawn nonce may collide with an open one before
/// the issue is refused. A collision of 256-bit values means a broken random
/// source, so more than a couple of tries would only hide the failure.
const NONCE_DRAW_ATTEMPTS: usize = 3;

/// Length of a challenge subject: the mailbox id and the intro queue key are
/// both 32 bytes (ADR 0021 §2.4).
const SUBJECT_BYTES: usize = 32;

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

    /// Issues a fresh nonce for `purpose` and `subject` to `requester`, making
    /// room when a limit is reached: at the per-peer limit the requester's own
    /// oldest challenge goes, at the total limit the oldest challenge of the
    /// peer that holds the most (see the module documentation).
    ///
    /// This is the `Challenge` request: it refuses
    /// [`ChallengePurpose::IntroTicket`] (returns `None`), so a ticket can only
    /// come from [`ChallengeBook::issue_intro_ticket`].
    ///
    /// The subject (a mailbox id or an intro queue key) does not have to
    /// exist: every subject gets a challenge, so issuing reveals nothing about
    /// which ones are registered.
    ///
    /// Returns `None`, and leaves every open challenge in place, when the
    /// purpose is not requestable, the limits allow no challenge at all, the
    /// expiry time does not fit, the random source fails (logged, no bytes),
    /// or it repeats itself.
    pub fn issue(
        &self,
        purpose: ChallengePurpose,
        subject: &[u8; SUBJECT_BYTES],
        requester: &PeerId,
    ) -> Option<ChallengeNonce> {
        if !purpose.is_requestable() {
            return None;
        }
        self.issue_entry(purpose, subject, requester)
    }

    /// Issues an intro ticket nonce for `queue_key` to `requester`. Only
    /// `ReserveIntro` may call this, after the intro limiter has admitted the
    /// request (ADR 0021 §2.4, §2.7); only `PutIntro` redeems it. Limits and
    /// eviction are those of [`ChallengeBook::issue`].
    pub fn issue_intro_ticket(
        &self,
        queue_key: &IntroQueueKey,
        requester: &PeerId,
    ) -> Option<ChallengeNonce> {
        self.issue_entry(
            ChallengePurpose::IntroTicket,
            queue_key.as_bytes(),
            requester,
        )
    }

    fn issue_entry(
        &self,
        purpose: ChallengePurpose,
        subject: &[u8; SUBJECT_BYTES],
        requester: &PeerId,
    ) -> Option<ChallengeNonce> {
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
            state.drop_heaviest_peers_oldest();
        }
        let sequence = state.take_sequence();
        state.insert(
            nonce,
            Outstanding {
                purpose,
                subject: *subject,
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

    /// Spends `nonce`: returns whether it was open, unexpired, issued to
    /// `requester`, and issued for exactly this `purpose` and `subject`.
    ///
    /// `requester` is the peer the transport authenticated for the request,
    /// never an id read from the message. A nonce issued to another peer is
    /// refused and **left in place**: spending it would let anyone who learns
    /// a nonce burn the owner's challenge. From the right peer, the nonce is
    /// removed whatever the outcome (wrong purpose, wrong subject, expired),
    /// so the owner can try it exactly once.
    pub fn redeem(
        &self,
        nonce: &ChallengeNonce,
        purpose: ChallengePurpose,
        subject: &[u8; SUBJECT_BYTES],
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
            challenge.purpose == purpose
                && challenge.subject == *subject
                && challenge.is_live_at(now)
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

    const READ: ChallengePurpose = ChallengePurpose::MailboxRead;

    fn mailbox(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn a_challenge_is_redeemed_once_for_its_mailbox() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &mailbox(1), &peer).unwrap();
        assert!(book.redeem(&nonce, READ, &mailbox(1), &peer));
        assert!(
            !book.redeem(&nonce, READ, &mailbox(1), &peer),
            "second use must fail"
        );
        assert_eq!(book.open_challenges(), 0);
    }

    #[test]
    fn a_challenge_cannot_be_redeemed_by_another_peer_and_stays_open_for_its_owner() {
        let (_clock, book) = book();
        let (owner, thief) = (PeerId::random(), PeerId::random());
        let nonce = book.issue(READ, &mailbox(1), &owner).unwrap();
        assert!(!book.redeem(&nonce, READ, &mailbox(1), &thief));
        assert_eq!(book.open_challenges(), 1, "the thief did not spend it");
        assert_eq!(book.open_challenges_for(&owner), 1);
        assert!(book.redeem(&nonce, READ, &mailbox(1), &owner));
    }

    const INTRO_READ: ChallengePurpose = ChallengePurpose::IntroRead;
    const TICKET: ChallengePurpose = ChallengePurpose::IntroTicket;

    fn queue_key(n: u8) -> IntroQueueKey {
        IntroQueueKey::new([n; 32])
    }

    #[test]
    fn a_read_challenge_presented_as_an_intro_ticket_is_refused_and_spent() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        // Same subject bytes, same peer, same nonce: only the purpose differs.
        let nonce = book.issue(INTRO_READ, &[7; 32], &peer).unwrap();
        assert!(!book.redeem(&nonce, TICKET, &[7; 32], &peer));
        assert!(
            !book.redeem(&nonce, INTRO_READ, &[7; 32], &peer),
            "the failed try spent it"
        );
    }

    #[test]
    fn an_intro_ticket_presented_as_a_read_challenge_is_refused_and_spent() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue_intro_ticket(&queue_key(7), &peer).unwrap();
        assert!(!book.redeem(&nonce, INTRO_READ, &[7; 32], &peer));
        let nonce = book.issue_intro_ticket(&queue_key(7), &peer).unwrap();
        assert!(!book.redeem(&nonce, READ, &[7; 32], &peer));
        assert_eq!(book.open_challenges(), 0);
    }

    #[test]
    fn a_mailbox_read_challenge_is_refused_as_an_intro_read_with_the_same_subject() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &[7; 32], &peer).unwrap();
        assert!(!book.redeem(&nonce, INTRO_READ, &[7; 32], &peer));
    }

    #[test]
    fn an_intro_ticket_is_redeemed_once_for_its_purpose_and_queue_key() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue_intro_ticket(&queue_key(7), &peer).unwrap();
        assert!(book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &peer));
        assert!(!book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &peer));
    }

    #[test]
    fn an_intro_ticket_for_another_queue_key_or_peer_is_refused() {
        let (_clock, book) = book();
        let (owner, other) = (PeerId::random(), PeerId::random());
        let nonce = book.issue_intro_ticket(&queue_key(7), &owner).unwrap();
        assert!(!book.redeem(&nonce, TICKET, queue_key(8).as_bytes(), &owner));
        let nonce = book.issue_intro_ticket(&queue_key(7), &owner).unwrap();
        assert!(!book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &other));
        assert!(book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &owner));
    }

    #[test]
    fn an_expired_intro_ticket_is_refused() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue_intro_ticket(&queue_key(7), &peer).unwrap();
        clock.advance(Duration::from_secs(30));
        assert!(!book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &peer));
    }

    #[test]
    fn a_challenge_request_for_the_intro_ticket_purpose_issues_nothing() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        assert_eq!(book.issue(TICKET, &[7; 32], &peer), None);
        assert_eq!(book.open_challenges(), 0);
    }

    #[test]
    fn intro_read_challenges_are_redeemed_once_for_their_queue_key() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book
            .issue(INTRO_READ, queue_key(7).as_bytes(), &peer)
            .unwrap();
        assert!(!book.redeem(&nonce, INTRO_READ, queue_key(8).as_bytes(), &peer));
        let nonce = book
            .issue(INTRO_READ, queue_key(7).as_bytes(), &peer)
            .unwrap();
        assert!(book.redeem(&nonce, INTRO_READ, queue_key(7).as_bytes(), &peer));
    }

    #[test]
    fn two_issues_give_different_nonces() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let first = book.issue(READ, &mailbox(1), &peer).unwrap();
        let second = book.issue(READ, &mailbox(1), &peer).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn a_nonce_that_was_never_issued_is_refused() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        assert!(!book.redeem(&ChallengeNonce::new([9; 32]), READ, &mailbox(1), &peer));
    }

    #[test]
    fn a_challenge_for_one_mailbox_is_refused_for_another_and_is_spent() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &mailbox(1), &peer).unwrap();
        assert!(!book.redeem(&nonce, READ, &mailbox(2), &peer));
        assert!(
            !book.redeem(&nonce, READ, &mailbox(1), &peer),
            "the failed try spent it"
        );
    }

    #[test]
    fn a_challenge_expires_exactly_at_the_ttl() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let valid = book.issue(READ, &mailbox(1), &peer).unwrap();
        let expired = book.issue(READ, &mailbox(1), &peer).unwrap();
        clock.advance(Duration::from_secs(30) - Duration::from_millis(1));
        assert!(book.redeem(&valid, READ, &mailbox(1), &peer));
        clock.advance(Duration::from_millis(1));
        assert!(!book.redeem(&expired, READ, &mailbox(1), &peer));
    }

    #[test]
    fn a_clock_that_goes_backwards_does_not_revive_or_extend_a_challenge() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &mailbox(1), &peer).unwrap();
        clock.set_back(Duration::from_secs(5));
        assert!(!book.redeem(&nonce, READ, &mailbox(1), &peer));
    }

    #[test]
    fn expired_challenges_are_purged_when_a_new_one_is_issued() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let _ = book.issue(READ, &mailbox(1), &peer).unwrap();
        let _ = book.issue(READ, &mailbox(1), &peer).unwrap();
        assert_eq!(book.open_challenges(), 2);
        clock.advance(Duration::from_secs(31));
        let _ = book.issue(READ, &mailbox(1), &peer).unwrap();
        assert_eq!(book.open_challenges(), 1);
    }

    #[test]
    fn a_peer_over_its_limit_loses_its_own_oldest_challenge_only() {
        let (_clock, book) = book();
        let (flooder, reader) = (PeerId::random(), PeerId::random());
        let readers_nonce = book.issue(READ, &mailbox(1), &reader).unwrap();
        let oldest = book.issue(READ, &mailbox(1), &flooder).unwrap();
        let middle = book.issue(READ, &mailbox(1), &flooder).unwrap();
        let newest = book.issue(READ, &mailbox(1), &flooder).unwrap();
        assert!(
            !book.redeem(&oldest, READ, &mailbox(1), &flooder),
            "dropped"
        );
        assert!(book.redeem(&middle, READ, &mailbox(1), &flooder));
        assert!(book.redeem(&newest, READ, &mailbox(1), &flooder));
        assert!(
            book.redeem(&readers_nonce, READ, &mailbox(1), &reader),
            "untouched"
        );
    }

    #[test]
    fn the_total_limit_drops_the_oldest_and_keeps_the_book_bounded() {
        let (_clock, book) = book();
        let issued: Vec<(PeerId, ChallengeNonce)> = (0..10)
            .map(|_| {
                let peer = PeerId::random();
                (peer, book.issue(READ, &mailbox(1), &peer).unwrap())
            })
            .collect();
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        let (dropped, kept) = issued.split_at(issued.len() - LIMITS.max_outstanding);
        for (peer, nonce) in dropped {
            assert!(!book.redeem(nonce, READ, &mailbox(1), peer));
        }
        for (peer, nonce) in kept {
            assert!(book.redeem(nonce, READ, &mailbox(1), peer));
        }
    }

    #[test]
    fn per_peer_counts_follow_issue_redeem_expiry_and_eviction() {
        let (clock, book) = book();
        let (alice, bob) = (PeerId::random(), PeerId::random());
        let first = book.issue(READ, &mailbox(1), &alice).unwrap();
        let _ = book.issue(READ, &mailbox(1), &alice).unwrap();
        let _ = book.issue(READ, &mailbox(1), &bob).unwrap();
        assert_eq!(
            (
                book.open_challenges_for(&alice),
                book.open_challenges_for(&bob)
            ),
            (2, 1)
        );
        // Redeem, successful or not, lowers the count once.
        assert!(book.redeem(&first, READ, &mailbox(1), &alice));
        assert!(!book.redeem(&first, READ, &mailbox(1), &alice));
        assert_eq!(book.open_challenges_for(&alice), 1);
        // Per-peer eviction keeps the peer at its limit.
        let _ = book.issue(READ, &mailbox(1), &alice).unwrap();
        let _ = book.issue(READ, &mailbox(1), &alice).unwrap();
        assert_eq!(book.open_challenges_for(&alice), LIMITS.max_per_peer);
        // Total eviction: carol fills the book to 4, then dave evicts from alice,
        // who holds the most, and not the oldest challenge overall (bob's).
        let (carol, dave) = (PeerId::random(), PeerId::random());
        let _ = book.issue(READ, &mailbox(1), &carol).unwrap();
        let _ = book.issue(READ, &mailbox(1), &dave).unwrap();
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        assert_eq!(book.open_challenges_for(&alice), 1);
        assert_eq!(book.open_challenges_for(&bob), 1);
        // Expiry sweep empties every counter.
        clock.advance(Duration::from_secs(31));
        let erin = PeerId::random();
        let _ = book.issue(READ, &mailbox(1), &erin).unwrap();
        for gone in [&alice, &bob, &carol, &dave] {
            assert_eq!(book.open_challenges_for(gone), 0);
        }
        assert_eq!(book.open_challenges_for(&erin), 1);
        let state = book.state();
        assert_eq!(state.per_peer.len(), 1, "no zero-count entries are kept");
        assert!(state.is_consistent());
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
            let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        }
        let oldest = book.issue(READ, &mailbox(1), &flooder).unwrap();
        let newest = book.issue(READ, &mailbox(1), &flooder).unwrap();
        let mut state = book.state();
        let flooder_set_len = state
            .per_peer
            .get(&flooder)
            .map(std::collections::BTreeMap::len);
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

    /// A book of 6 with at most 3 per peer, to give fair share room to show.
    const FAIR_LIMITS: ChallengeLimits = ChallengeLimits {
        ttl: Duration::from_secs(30),
        max_outstanding: 6,
        max_per_peer: 3,
    };

    fn fair_book() -> ChallengeBook {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        ChallengeBook::new(FAIR_LIMITS, clock).unwrap()
    }

    #[test]
    fn at_the_total_limit_the_peer_holding_the_most_loses_its_oldest_challenge() {
        let book = fair_book();
        let (reader, flooder) = (PeerId::random(), PeerId::random());
        // The reader's challenge is the oldest of the whole book.
        let readers_nonce = book.issue(READ, &mailbox(1), &reader).unwrap();
        let flooders: Vec<ChallengeNonce> = (0..3)
            .map(|_| book.issue(READ, &mailbox(1), &flooder).unwrap())
            .collect();
        let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        assert_eq!(book.open_challenges(), FAIR_LIMITS.max_outstanding);
        // A newcomer arrives at the limit: the flooder pays, not the reader.
        let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        assert_eq!(book.open_challenges_for(&flooder), 2);
        assert!(
            !book.redeem(&flooders[0], READ, &mailbox(1), &flooder),
            "dropped"
        );
        assert!(book.redeem(&flooders[1], READ, &mailbox(1), &flooder));
        assert!(book.redeem(&readers_nonce, READ, &mailbox(1), &reader));
    }

    #[test]
    fn peers_with_the_same_count_lose_the_one_whose_oldest_challenge_is_oldest() {
        let book = fair_book();
        let (older, newer) = (PeerId::random(), PeerId::random());
        let older_nonces: Vec<ChallengeNonce> = (0..2)
            .map(|_| book.issue(READ, &mailbox(1), &older).unwrap())
            .collect();
        let newer_nonces: Vec<ChallengeNonce> = (0..2)
            .map(|_| book.issue(READ, &mailbox(1), &newer).unwrap())
            .collect();
        for _ in 0..2 {
            let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        }
        let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        assert!(!book.redeem(&older_nonces[0], READ, &mailbox(1), &older));
        assert!(book.redeem(&newer_nonces[0], READ, &mailbox(1), &newer));
    }

    #[test]
    fn fewer_than_total_minus_one_identities_cannot_displace_a_reader_however_often_they_ask() {
        let book = fair_book();
        let reader = PeerId::random();
        let readers_nonce = book.issue(READ, &mailbox(1), &reader).unwrap();
        // Four identities (one fewer than the five other slots) ask 100 times
        // each, in turn. With the oldest-first rule the reader's challenge,
        // the oldest, would be gone after the book first filled.
        let flooders: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for _ in 0..100 {
            for flooder in &flooders {
                let _ = book.issue(READ, &mailbox(1), flooder).unwrap();
            }
        }
        assert_eq!(book.open_challenges_for(&reader), 1);
        assert!(book.redeem(&readers_nonce, READ, &mailbox(1), &reader));
    }

    #[test]
    fn a_reader_is_displaced_only_when_every_open_challenge_has_its_own_peer() {
        let book = fair_book();
        let reader = PeerId::random();
        let readers_nonce = book.issue(READ, &mailbox(1), &reader).unwrap();
        // Five more peers hold one each: the book is full, the reader is the
        // oldest, and everyone holds exactly one.
        for _ in 0..5 {
            let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        }
        assert!(book.state().is_consistent());
        let _ = book.issue(READ, &mailbox(1), &PeerId::random()).unwrap();
        assert!(
            !book.redeem(&readers_nonce, READ, &mailbox(1), &reader),
            "with six distinct peers, the oldest goes (the bound of the module documentation)"
        );
    }

    #[test]
    fn the_indexes_stay_consistent_through_issue_redeem_expiry_and_both_evictions() {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let book = ChallengeBook::new(FAIR_LIMITS, clock.clone()).unwrap();
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let mut nonces = Vec::new();
        for round in 0..40_u64 {
            let peer = peers[usize::try_from(round % 4).unwrap()];
            nonces.push((peer, book.issue(READ, &mailbox(1), &peer).unwrap()));
            if round % 5 == 0 {
                let (owner, nonce) = nonces[nonces.len() / 2];
                let _ = book.redeem(&nonce, READ, &mailbox(1), &owner);
            }
            if round % 11 == 0 {
                clock.advance(Duration::from_secs(10));
            }
            assert!(book.state().is_consistent(), "round {round}");
            assert!(book.open_challenges() <= FAIR_LIMITS.max_outstanding);
        }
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
            assert_eq!(book.issue(READ, &mailbox(1), &PeerId::random()), None);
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
                (peer, book.issue(READ, &mailbox(1), &peer).unwrap())
            })
            .collect();
        source.failing.store(true, Ordering::SeqCst);
        assert_eq!(book.issue(READ, &mailbox(1), &PeerId::random()), None);
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        // Every challenge issued before the failure is still good.
        for (peer, nonce) in &issued {
            assert!(book.redeem(nonce, READ, &mailbox(1), peer));
        }
        // The source recovers: issuing works again.
        source.failing.store(false, Ordering::SeqCst);
        assert!(book.issue(READ, &mailbox(1), &PeerId::random()).is_some());
    }

    #[test]
    fn a_failing_source_does_not_evict_a_peer_at_its_own_limit() {
        let (source, book) = switchable_book();
        let peer = PeerId::random();
        let first = book.issue(READ, &mailbox(1), &peer).unwrap();
        let second = book.issue(READ, &mailbox(1), &peer).unwrap();
        source.failing.store(true, Ordering::SeqCst);
        assert_eq!(book.issue(READ, &mailbox(1), &peer), None);
        assert!(book.redeem(&first, READ, &mailbox(1), &peer));
        assert!(book.redeem(&second, READ, &mailbox(1), &peer));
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
        assert!(book.issue(READ, &mailbox(1), &peer).is_some());
        assert_eq!(book.issue(READ, &mailbox(1), &peer), None);
        assert_eq!(book.open_challenges(), 1);
    }
}
