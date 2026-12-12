// SPDX-License-Identifier: AGPL-3.0-only
//! The challenges this node has issued and not yet seen answered. Reading a mailbox
//! needs a signature over a nonce the node issued (spec §4.5); [`ChallengeBook`]
//! makes that nonce one-time and bound.
//!
//! - **Single use.** [`ChallengeBook::redeem`] removes the nonce whether or not the proof
//!   is valid. The key is the nonce, not a randomized, malleable `XEdDSA` signature.
//! - **Bound** to the purpose, subject, nonce, authenticated peer and expiry
//!   together (ADR 0021 §2.4); another peer's attempt leaves the challenge intact.
//! - **Expiry** by [`ChallengeLimits::ttl`] on the injected [`Clock`]; a clock that
//!   moves backwards expires challenges instead of extending them.
//! - **Bounded with a fair share per source prefix.** A challenge is counted under
//!   the source prefix of the connection that carried the request (the cut of the
//!   connection gate; one shared key for a connection with no IP source). At the
//!   per-prefix limit the oldest challenge of that prefix is dropped, and at the
//!   total limit the oldest challenge of the prefix that holds the most, so a flood
//!   pays for itself first whatever the number of peer ids it uses (ADR 0018
//!   section 5). The per-peer limit stays as a backstop. The flood bound is the
//!   request rate (`crate::request_limiter`), not the connection limits (ADR 0021
//!   section 2.0, "Challenge limits": the real bound).
//! - **Memory only**: a restart invalidates every open challenge.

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

use crate::{
    connection_gate::SourcePrefix,
    nonce_source::{NonceSource, SystemNonceSource},
};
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

/// Who asks for a challenge: the peer the transport authenticated, which the
/// challenge is bound to, and the source prefix of the connection, which the fair
/// share counts it under. Neither comes from the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asker {
    /// The authenticated peer.
    pub peer: PeerId,
    /// The source prefix the connection gate cut; `None` for a connection with no
    /// IP address, which is counted under one shared key.
    pub source: Option<SourcePrefix>,
}

/// Limits of a [`ChallengeBook`]. They come from the validated node
/// configuration, which caps `ttl` at 300 s and `max_outstanding` at 262144
/// (spec §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeLimits {
    /// How long a challenge stays valid after it is issued.
    pub ttl: Duration,
    /// Most challenges open at once, over all peers.
    pub max_outstanding: usize,
    /// Most challenges open at once for one requesting peer: a backstop.
    pub max_per_peer: usize,
    /// Most challenges open at once for one source prefix.
    pub max_per_prefix: usize,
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

    /// Issues a fresh nonce for `purpose` and `subject` to `asker`, making
    /// room when a limit is reached: at the per-peer limit the peer's own
    /// oldest challenge goes, at the per-prefix limit the oldest challenge of
    /// the prefix, at the total limit the oldest challenge of the prefix that
    /// holds the most (see the module documentation).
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
        asker: &Asker,
    ) -> Option<ChallengeNonce> {
        if !purpose.is_requestable() {
            return None;
        }
        self.issue_entry(purpose, subject, asker)
    }

    /// Issues an intro ticket nonce for `queue_key` to `asker`. Only
    /// `ReserveIntro` may call this, after the intro limiter has admitted the
    /// request (ADR 0021 §2.4, §2.7); only `PutIntro` redeems it. Limits and
    /// eviction are those of [`ChallengeBook::issue`].
    pub fn issue_intro_ticket(
        &self,
        queue_key: &IntroQueueKey,
        asker: &Asker,
    ) -> Option<ChallengeNonce> {
        self.issue_entry(ChallengePurpose::IntroTicket, queue_key.as_bytes(), asker)
    }

    fn issue_entry(
        &self,
        purpose: ChallengePurpose,
        subject: &[u8; SUBJECT_BYTES],
        asker: &Asker,
    ) -> Option<ChallengeNonce> {
        let limits = &self.limits;
        if limits.max_outstanding == 0 || limits.max_per_peer == 0 || limits.max_per_prefix == 0 {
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
        if state.count_for(&asker.peer) >= self.limits.max_per_peer {
            state.drop_oldest_of(&asker.peer);
        }
        if state.count_for_source(&asker.source) >= self.limits.max_per_prefix {
            state.drop_oldest_of_source(&asker.source);
        }
        if state.by_nonce.len() >= self.limits.max_outstanding {
            state.drop_heaviest_sources_oldest();
        }
        let sequence = state.take_sequence();
        state.insert(
            nonce,
            Outstanding {
                purpose,
                subject: *subject,
                requested_by: asker.peer,
                source: asker.source,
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

    /// How many challenges `source` has open (live or not yet purged).
    #[must_use]
    pub fn open_challenges_for_source(&self, source: &Option<SourcePrefix>) -> usize {
        self.state().count_for_source(source)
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
        max_per_prefix: 2,
    };

    fn book() -> (Arc<ManualClock>, ChallengeBook) {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        (clock.clone(), ChallengeBook::new(LIMITS, clock).unwrap())
    }

    const READ: ChallengePurpose = ChallengePurpose::MailboxRead;

    fn mailbox(n: u8) -> [u8; 32] {
        [n; 32]
    }

    /// `peer` asking from a prefix of its own: the last four bytes of a random peer id are
    /// random, so two peers do not share one.
    fn ask(peer: &PeerId) -> Asker {
        let bytes = peer.to_bytes();
        let tail: [u8; 4] = bytes[bytes.len() - 4..].try_into().unwrap();
        Asker {
            peer: *peer,
            source: Some(SourcePrefix::V4(u32::from_be_bytes(tail))),
        }
    }

    /// `peer` asking from the prefix numbered `prefix`.
    fn ask_from(prefix: u32, peer: &PeerId) -> Asker {
        Asker {
            peer: *peer,
            source: Some(SourcePrefix::V4(prefix)),
        }
    }

    #[test]
    fn a_challenge_is_redeemed_once_for_its_mailbox() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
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
        let nonce = book.issue(READ, &mailbox(1), &ask(&owner)).unwrap();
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
        let nonce = book.issue(INTRO_READ, &[7; 32], &ask(&peer)).unwrap();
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
        let nonce = book.issue_intro_ticket(&queue_key(7), &ask(&peer)).unwrap();
        assert!(!book.redeem(&nonce, INTRO_READ, &[7; 32], &peer));
        let nonce = book.issue_intro_ticket(&queue_key(7), &ask(&peer)).unwrap();
        assert!(!book.redeem(&nonce, READ, &[7; 32], &peer));
        assert_eq!(book.open_challenges(), 0);
    }

    #[test]
    fn a_mailbox_read_challenge_is_refused_as_an_intro_read_with_the_same_subject() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &[7; 32], &ask(&peer)).unwrap();
        assert!(!book.redeem(&nonce, INTRO_READ, &[7; 32], &peer));
    }

    #[test]
    fn an_intro_ticket_is_redeemed_once_for_its_purpose_and_queue_key() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue_intro_ticket(&queue_key(7), &ask(&peer)).unwrap();
        assert!(book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &peer));
        assert!(!book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &peer));
    }

    #[test]
    fn an_intro_ticket_for_another_queue_key_or_peer_is_refused() {
        let (_clock, book) = book();
        let (owner, other) = (PeerId::random(), PeerId::random());
        let nonce = book
            .issue_intro_ticket(&queue_key(7), &ask(&owner))
            .unwrap();
        assert!(!book.redeem(&nonce, TICKET, queue_key(8).as_bytes(), &owner));
        let nonce = book
            .issue_intro_ticket(&queue_key(7), &ask(&owner))
            .unwrap();
        assert!(!book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &other));
        assert!(book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &owner));
    }

    #[test]
    fn an_expired_intro_ticket_is_refused() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue_intro_ticket(&queue_key(7), &ask(&peer)).unwrap();
        clock.advance(Duration::from_secs(30));
        assert!(!book.redeem(&nonce, TICKET, queue_key(7).as_bytes(), &peer));
    }

    /// The one call-path test of the `is_requestable` refusal in `issue`: the
    /// proto decode refuses the purpose first, so this is the guard behind it.
    #[test]
    fn a_challenge_request_for_the_intro_ticket_purpose_issues_nothing() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        assert_eq!(book.issue(TICKET, &[7; 32], &ask(&peer)), None);
        assert_eq!(book.open_challenges(), 0);
    }

    #[test]
    fn intro_read_challenges_are_redeemed_once_for_their_queue_key() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let nonce = book
            .issue(INTRO_READ, queue_key(7).as_bytes(), &ask(&peer))
            .unwrap();
        assert!(!book.redeem(&nonce, INTRO_READ, queue_key(8).as_bytes(), &peer));
        let nonce = book
            .issue(INTRO_READ, queue_key(7).as_bytes(), &ask(&peer))
            .unwrap();
        assert!(book.redeem(&nonce, INTRO_READ, queue_key(7).as_bytes(), &peer));
    }

    #[test]
    fn two_issues_give_different_nonces() {
        let (_clock, book) = book();
        let peer = PeerId::random();
        let first = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        let second = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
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
        let nonce = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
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
        let valid = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        let expired = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        clock.advance(Duration::from_secs(30) - Duration::from_millis(1));
        assert!(book.redeem(&valid, READ, &mailbox(1), &peer));
        clock.advance(Duration::from_millis(1));
        assert!(!book.redeem(&expired, READ, &mailbox(1), &peer));
    }

    #[test]
    fn a_clock_that_goes_backwards_does_not_revive_or_extend_a_challenge() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let nonce = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        clock.set_back(Duration::from_secs(5));
        assert!(!book.redeem(&nonce, READ, &mailbox(1), &peer));
    }

    #[test]
    fn expired_challenges_are_purged_when_a_new_one_is_issued() {
        let (clock, book) = book();
        let peer = PeerId::random();
        let _ = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        let _ = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        assert_eq!(book.open_challenges(), 2);
        clock.advance(Duration::from_secs(31));
        let _ = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        assert_eq!(book.open_challenges(), 1);
    }

    #[test]
    fn a_peer_over_its_limit_loses_its_own_oldest_challenge_only() {
        let (_clock, book) = book();
        let (flooder, reader) = (PeerId::random(), PeerId::random());
        let readers_nonce = book.issue(READ, &mailbox(1), &ask(&reader)).unwrap();
        let oldest = book.issue(READ, &mailbox(1), &ask(&flooder)).unwrap();
        let middle = book.issue(READ, &mailbox(1), &ask(&flooder)).unwrap();
        let newest = book.issue(READ, &mailbox(1), &ask(&flooder)).unwrap();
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
                (peer, book.issue(READ, &mailbox(1), &ask(&peer)).unwrap())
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
        let first = book.issue(READ, &mailbox(1), &ask(&alice)).unwrap();
        let _ = book.issue(READ, &mailbox(1), &ask(&alice)).unwrap();
        let _ = book.issue(READ, &mailbox(1), &ask(&bob)).unwrap();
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
        let _ = book.issue(READ, &mailbox(1), &ask(&alice)).unwrap();
        let _ = book.issue(READ, &mailbox(1), &ask(&alice)).unwrap();
        assert_eq!(book.open_challenges_for(&alice), LIMITS.max_per_peer);
        // Total eviction: carol fills the book to 4, then dave evicts from alice,
        // who holds the most, and not the oldest challenge overall (bob's).
        let (carol, dave) = (PeerId::random(), PeerId::random());
        let _ = book.issue(READ, &mailbox(1), &ask(&carol)).unwrap();
        let _ = book.issue(READ, &mailbox(1), &ask(&dave)).unwrap();
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        assert_eq!(book.open_challenges_for(&alice), 1);
        assert_eq!(book.open_challenges_for(&bob), 1);
        // Expiry sweep empties every counter.
        clock.advance(Duration::from_secs(31));
        let erin = PeerId::random();
        let _ = book.issue(READ, &mailbox(1), &ask(&erin)).unwrap();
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
            let _ = book
                .issue(READ, &mailbox(1), &ask(&PeerId::random()))
                .unwrap();
        }
        let oldest = book.issue(READ, &mailbox(1), &ask(&flooder)).unwrap();
        let newest = book.issue(READ, &mailbox(1), &ask(&flooder)).unwrap();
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
        max_per_prefix: 3,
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
        let readers_nonce = book.issue(READ, &mailbox(1), &ask(&reader)).unwrap();
        let flooders: Vec<ChallengeNonce> = (0..3)
            .map(|_| book.issue(READ, &mailbox(1), &ask(&flooder)).unwrap())
            .collect();
        let _ = book
            .issue(READ, &mailbox(1), &ask(&PeerId::random()))
            .unwrap();
        let _ = book
            .issue(READ, &mailbox(1), &ask(&PeerId::random()))
            .unwrap();
        assert_eq!(book.open_challenges(), FAIR_LIMITS.max_outstanding);
        // A newcomer arrives at the limit: the flooder pays, not the reader.
        let _ = book
            .issue(READ, &mailbox(1), &ask(&PeerId::random()))
            .unwrap();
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
            .map(|_| book.issue(READ, &mailbox(1), &ask(&older)).unwrap())
            .collect();
        let newer_nonces: Vec<ChallengeNonce> = (0..2)
            .map(|_| book.issue(READ, &mailbox(1), &ask(&newer)).unwrap())
            .collect();
        for _ in 0..2 {
            let _ = book
                .issue(READ, &mailbox(1), &ask(&PeerId::random()))
                .unwrap();
        }
        let _ = book
            .issue(READ, &mailbox(1), &ask(&PeerId::random()))
            .unwrap();
        assert!(!book.redeem(&older_nonces[0], READ, &mailbox(1), &older));
        assert!(book.redeem(&newer_nonces[0], READ, &mailbox(1), &newer));
    }

    #[test]
    fn fewer_than_total_minus_one_identities_cannot_displace_a_reader_however_often_they_ask() {
        let book = fair_book();
        let reader = PeerId::random();
        let readers_nonce = book.issue(READ, &mailbox(1), &ask(&reader)).unwrap();
        // Four identities (one fewer than the five other slots) ask 100 times
        // each, in turn. With the oldest-first rule the reader's challenge,
        // the oldest, would be gone after the book first filled.
        let flooders: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for _ in 0..100 {
            for flooder in &flooders {
                let _ = book.issue(READ, &mailbox(1), &ask(flooder)).unwrap();
            }
        }
        assert_eq!(book.open_challenges_for(&reader), 1);
        assert!(book.redeem(&readers_nonce, READ, &mailbox(1), &reader));
    }

    #[test]
    fn a_reader_is_displaced_only_when_every_open_challenge_has_its_own_prefix() {
        let book = fair_book();
        let reader = PeerId::random();
        let readers_nonce = book.issue(READ, &mailbox(1), &ask(&reader)).unwrap();
        // Five more prefixes hold one each: the book is full, the reader is the
        // oldest, and every prefix holds exactly one.
        for _ in 0..5 {
            let _ = book
                .issue(READ, &mailbox(1), &ask(&PeerId::random()))
                .unwrap();
        }
        assert!(book.state().is_consistent());
        let _ = book
            .issue(READ, &mailbox(1), &ask(&PeerId::random()))
            .unwrap();
        assert!(
            !book.redeem(&readers_nonce, READ, &mailbox(1), &reader),
            "with six distinct prefixes, the oldest goes (the bound of the module documentation)"
        );
    }

    #[test]
    fn many_peer_ids_on_one_prefix_hit_the_prefix_limit_and_lose_the_oldest_of_the_prefix() {
        let book = fair_book();
        let reader = PeerId::random();
        let readers_nonce = book.issue(READ, &mailbox(1), &ask(&reader)).unwrap();
        // Five peer ids, one challenge each, all from prefix 7.
        let flood: Vec<(PeerId, ChallengeNonce)> = (0..5)
            .map(|_| {
                let peer = PeerId::random();
                (
                    peer,
                    book.issue(READ, &mailbox(1), &ask_from(7, &peer)).unwrap(),
                )
            })
            .collect();
        let prefix = Some(SourcePrefix::V4(7));
        assert_eq!(
            book.open_challenges_for_source(&prefix),
            FAIR_LIMITS.max_per_prefix
        );
        for (peer, nonce) in &flood[..2] {
            assert!(!book.redeem(nonce, READ, &mailbox(1), peer), "dropped");
        }
        for (peer, nonce) in &flood[2..] {
            assert!(book.redeem(nonce, READ, &mailbox(1), peer));
        }
        assert!(book.redeem(&readers_nonce, READ, &mailbox(1), &reader));
    }

    #[test]
    fn a_reader_in_its_own_prefix_keeps_its_challenge_while_other_prefixes_fill_the_book() {
        let book = fair_book();
        let reader = PeerId::random();
        let readers_nonce = book
            .issue(READ, &mailbox(1), &ask_from(1, &reader))
            .unwrap();
        // Prefix 2 is at its limit with three peer ids, prefix 3 holds two: the book is full.
        let heavy: Vec<(PeerId, ChallengeNonce)> = (0..3)
            .map(|_| {
                let peer = PeerId::random();
                (
                    peer,
                    book.issue(READ, &mailbox(1), &ask_from(2, &peer)).unwrap(),
                )
            })
            .collect();
        let light: Vec<(PeerId, ChallengeNonce)> = (0..2)
            .map(|_| {
                let peer = PeerId::random();
                (
                    peer,
                    book.issue(READ, &mailbox(1), &ask_from(3, &peer)).unwrap(),
                )
            })
            .collect();
        assert_eq!(book.open_challenges(), FAIR_LIMITS.max_outstanding);

        let newcomer = PeerId::random();
        let _ = book
            .issue(READ, &mailbox(1), &ask_from(4, &newcomer))
            .unwrap();

        // The prefix that holds the most pays, with its oldest challenge.
        assert_eq!(
            book.open_challenges_for_source(&Some(SourcePrefix::V4(2))),
            2
        );
        assert!(
            !book.redeem(&heavy[0].1, READ, &mailbox(1), &heavy[0].0),
            "dropped"
        );
        assert!(book.redeem(&heavy[1].1, READ, &mailbox(1), &heavy[1].0));
        assert!(book.redeem(&light[0].1, READ, &mailbox(1), &light[0].0));
        assert!(book.redeem(&readers_nonce, READ, &mailbox(1), &reader));
        assert!(book.state().is_consistent());
    }

    #[test]
    fn a_nonce_issued_to_one_peer_cannot_be_redeemed_by_another_peer_of_the_same_prefix() {
        let book = fair_book();
        let (owner, neighbour) = (PeerId::random(), PeerId::random());
        let nonce = book.issue(READ, &mailbox(1), &ask_from(7, &owner)).unwrap();
        assert!(!book.redeem(&nonce, READ, &mailbox(1), &neighbour));
        assert_eq!(
            book.open_challenges_for_source(&Some(SourcePrefix::V4(7))),
            1
        );
        assert!(book.redeem(&nonce, READ, &mailbox(1), &owner));
    }

    #[test]
    fn requests_with_no_ip_source_share_one_key_and_are_not_exempt() {
        let book = fair_book();
        let sourceless = |peer: &PeerId| Asker {
            peer: *peer,
            source: None,
        };
        let flood: Vec<(PeerId, ChallengeNonce)> = (0..4)
            .map(|_| {
                let peer = PeerId::random();
                (
                    peer,
                    book.issue(READ, &mailbox(1), &sourceless(&peer)).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            book.open_challenges_for_source(&None),
            FAIR_LIMITS.max_per_prefix
        );
        assert!(
            !book.redeem(&flood[0].1, READ, &mailbox(1), &flood[0].0),
            "dropped"
        );
        assert!(book.redeem(&flood[3].1, READ, &mailbox(1), &flood[3].0));
    }

    #[test]
    fn the_per_peer_limit_still_holds_for_a_peer_that_asks_from_several_prefixes() {
        let book = fair_book();
        let peer = PeerId::random();
        let nonces: Vec<ChallengeNonce> = (0..4)
            .map(|prefix| {
                book.issue(READ, &mailbox(1), &ask_from(prefix, &peer))
                    .unwrap()
            })
            .collect();
        assert_eq!(book.open_challenges_for(&peer), FAIR_LIMITS.max_per_peer);
        assert!(
            !book.redeem(&nonces[0], READ, &mailbox(1), &peer),
            "dropped"
        );
        assert!(book.redeem(&nonces[1], READ, &mailbox(1), &peer));
        assert!(book.state().is_consistent());
    }

    #[test]
    fn the_indexes_stay_consistent_through_issue_redeem_expiry_and_both_evictions() {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let book = ChallengeBook::new(FAIR_LIMITS, clock.clone()).unwrap();
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let mut nonces = Vec::new();
        for round in 0..40_u64 {
            let peer = peers[usize::try_from(round % 4).unwrap()];
            nonces.push((peer, book.issue(READ, &mailbox(1), &ask(&peer)).unwrap()));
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
            ChallengeLimits {
                max_per_prefix: 0,
                ..LIMITS
            },
        ] {
            let book = ChallengeBook::new(limits, clock.clone()).unwrap();
            assert_eq!(book.issue(READ, &mailbox(1), &ask(&PeerId::random())), None);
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
                (peer, book.issue(READ, &mailbox(1), &ask(&peer)).unwrap())
            })
            .collect();
        source.failing.store(true, Ordering::SeqCst);
        assert_eq!(book.issue(READ, &mailbox(1), &ask(&PeerId::random())), None);
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        // Every challenge issued before the failure is still good.
        for (peer, nonce) in &issued {
            assert!(book.redeem(nonce, READ, &mailbox(1), peer));
        }
        // The source recovers: issuing works again.
        source.failing.store(false, Ordering::SeqCst);
        assert!(
            book.issue(READ, &mailbox(1), &ask(&PeerId::random()))
                .is_some()
        );
    }

    #[test]
    fn a_failing_source_does_not_evict_a_peer_at_its_own_limit() {
        let (source, book) = switchable_book();
        let peer = PeerId::random();
        let first = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        let second = book.issue(READ, &mailbox(1), &ask(&peer)).unwrap();
        source.failing.store(true, Ordering::SeqCst);
        assert_eq!(book.issue(READ, &mailbox(1), &ask(&peer)), None);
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
        assert!(book.issue(READ, &mailbox(1), &ask(&peer)).is_some());
        assert_eq!(book.issue(READ, &mailbox(1), &ask(&peer)), None);
        assert_eq!(book.open_challenges(), 1);
    }
}
