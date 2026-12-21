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
//! - **Bounded with a fair share per source prefix and level.** A challenge is
//!   counted under the keys of the connection that carried the request: its base
//!   prefix and, for a native IPv6 source, its `/48` and `/32` (the cut of the
//!   connection gate; one shared key for a connection with no IP source). At a
//!   level's limit one challenge inside that full group is dropped: the oldest of
//!   the source's own group at its finest level, the oldest of the heaviest child
//!   group at a coarser one. At the total limit the oldest challenge of the base
//!   group that holds the most goes, so a flood pays for itself first whatever the
//!   number of peer ids or `/56` prefixes it uses (ADR 0018 section 5). The
//!   per-peer limit stays as a backstop. The flood bound is the request rate
//!   (`crate::request_limiter`), not the connection limits (ADR 0021 section 2.0,
//!   "Challenge limits": the real bound).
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
    connection_gate::{Level, LevelCaps, PrefixLengths, SourceKeys, SourcePrefix},
    nonce_source::NonceSource,
};
use state::{BookState, Group, Outstanding};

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
/// challenge is bound to, and the source keys of the connection, which the fair
/// share counts it under. Neither comes from the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asker {
    /// The authenticated peer.
    pub peer: PeerId,
    /// The keys the connection gate cut; `None` for a connection with no IP
    /// address, which is counted under one shared key.
    pub source: Option<SourceKeys>,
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
    /// Most challenges open at once for one base source prefix; the caps of the
    /// `/48` and `/32` levels follow from it and `max_outstanding` (ADR 0021
    /// section 2.0, "Challenge limits").
    pub max_per_prefix: usize,
    /// The validated prefix lengths of the connection gate, the ones that cut the
    /// base key of [`SourceKeys`] (`--ipv4-prefix-bits`, `--ipv6-prefix-bits`). The
    /// IPv6 length orders the three levels from the finest key to the coarsest; a
    /// length that differs from the gate's would not nest the groups of one level in
    /// the next, so the book takes the gate's own value and no bare number.
    pub prefixes: PrefixLengths,
}

/// The open challenges of one node. See the module documentation.
pub struct ChallengeBook {
    limits: ChallengeLimits,
    level_caps: LevelCaps,
    clock: Arc<dyn Clock>,
    nonce_source: Arc<dyn NonceSource>,
    state: Mutex<BookState>,
}

impl ChallengeBook {
    /// An empty book that reads the time from `clock` and draws nonces from
    /// `nonce_source` (the node passes its hedged system source, a test may
    /// inject a failing one).
    ///
    /// # Errors
    /// [`ChallengeSetupError::TtlOverflowsClock`] when `limits.ttl` added to
    /// the current time does not fit the clock's range.
    pub fn new(
        limits: ChallengeLimits,
        clock: Arc<dyn Clock>,
        nonce_source: Arc<dyn NonceSource>,
    ) -> Result<Self, ChallengeSetupError> {
        if clock.now().checked_add(limits.ttl).is_none() {
            return Err(ChallengeSetupError::TtlOverflowsClock { ttl: limits.ttl });
        }
        let count = |limit: usize| u64::try_from(limit).unwrap_or(u64::MAX);
        Ok(Self {
            limits,
            level_caps: LevelCaps::from_share(
                count(limits.max_per_prefix),
                Some(count(limits.max_outstanding)),
            ),
            clock,
            nonce_source,
            state: Mutex::new(BookState::new(limits.prefixes)),
        })
    }

    fn state(&self) -> MutexGuard<'_, BookState> {
        // Every change is a few map operations that keep the two maps in step;
        // a panic in between is not reachable from this module's code.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issues a fresh nonce for `purpose` and `subject` to `asker`, making
    /// room when a limit is reached: at the per-peer limit the peer's own
    /// oldest challenge goes, at the limit of a source level one challenge inside
    /// that full group, at the total limit the oldest challenge of the base
    /// group that holds the most (see the module documentation).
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
        // The clock is read with the book held: a reading taken before the lock
        // can be older than the issue time of a challenge another request
        // stored meanwhile, and the purge would drop that challenge as one
        // from the future.
        let mut state = self.state();
        let now = self.clock.now();
        let expires_at = now.checked_add(self.limits.ttl)?;
        state.purge_dead(now);
        // Drawn before anything is evicted: a failing source changes nothing.
        let nonce = self.draw_unused_nonce(&state)?;
        // One step each is enough: the counts never exceed the limits, so at
        // most one challenge is over by the time the new one goes in.
        if state.count_for(&asker.peer) >= self.limits.max_per_peer {
            state.drop_oldest_of(&asker.peer);
        }
        state.make_room_in_groups(asker.source, &self.level_caps);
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
        let mut state = self.state();
        let now = self.clock.now();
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
        self.state().count_of(Level::Base, Group::of_base(*source))
    }
}

/// Prefix lengths for the `const` limits of the unit tests: IPv4 at 32 bits and IPv6 at
/// `ipv6_bits`.
#[cfg(test)]
pub(crate) const fn test_prefixes(ipv6_bits: u8) -> PrefixLengths {
    match PrefixLengths::new(32, ipv6_bits) {
        Ok(prefixes) => prefixes,
        Err(_) => panic!("the test prefix length is in range"),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv6Addr},
        time::SystemTime,
    };

    use super::*;
    use crate::{
        connection_gate::{PrefixLengths, prefix_at},
        nonce_source::{
            NonceSourceError,
            tests::{SwitchableSource, test_source},
        },
    };
    use pigeon_platform::clock::ManualClock;

    const LIMITS: ChallengeLimits = ChallengeLimits {
        ttl: Duration::from_secs(30),
        max_outstanding: 4,
        max_per_peer: 2,
        max_per_prefix: 2,
        prefixes: test_prefixes(56),
    };

    fn book() -> (Arc<ManualClock>, ChallengeBook) {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        (
            clock.clone(),
            ChallengeBook::new(LIMITS, clock, test_source()).unwrap(),
        )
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
            source: Some(SourceKeys::single_level(SourcePrefix::V4(
                u32::from_be_bytes(tail),
            ))),
        }
    }

    /// `peer` asking from the prefix numbered `prefix`.
    fn ask_from(prefix: u32, peer: &PeerId) -> Asker {
        Asker {
            peer: *peer,
            source: Some(SourceKeys::single_level(SourcePrefix::V4(prefix))),
        }
    }

    /// How long the gated test waits for the other side before it fails.
    const GATE_BOUND: Duration = Duration::from_secs(2);

    /// A clock that moves one millisecond per reading and can stop its next
    /// reader after the reading, until it is released.
    struct GatedClock {
        inner: ManualClock,
        gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl Clock for GatedClock {
        fn now(&self) -> SystemTime {
            let time = self.inner.now();
            self.inner.advance(Duration::from_millis(1));
            let gate = self.gate.lock().unwrap().take();
            if let Some((reached, release)) = gate {
                reached.send(()).unwrap();
                release.recv_timeout(GATE_BOUND).unwrap();
            }
            time
        }
    }

    #[test]
    fn a_challenge_issued_beside_a_stalled_issue_stays_open() {
        let clock = Arc::new(GatedClock {
            inner: ManualClock::at_unix_secs(1_800_000_000),
            gate: Mutex::new(None),
        });
        let book = Arc::new(ChallengeBook::new(LIMITS, clock.clone(), test_source()).unwrap());
        let (reached, wait_for_reading) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        *clock.gate.lock().unwrap() = Some((reached, released));
        let stalled = std::thread::spawn({
            let book = Arc::clone(&book);
            let peer = PeerId::random();
            move || book.issue(READ, &mailbox(1), &ask(&peer))
        });
        // The stalled issue has read the clock: it is stopped there, whether or
        // not it holds the book.
        wait_for_reading
            .recv_timeout(GATE_BOUND)
            .expect("the stalled issue never read the clock");
        let fast_peer = PeerId::random();
        let (issued, wait_for_issue) = std::sync::mpsc::channel();
        let fast = std::thread::spawn({
            let book = Arc::clone(&book);
            move || {
                let nonce = book.issue(READ, &mailbox(2), &ask(&fast_peer));
                issued.send(()).unwrap();
                nonce
            }
        });
        // An issue that does not wait for the stalled one has read a later time
        // than it and is stored before it purges.
        let _ = wait_for_issue.recv_timeout(Duration::from_millis(200));
        release.send(()).unwrap();
        stalled.join().unwrap().unwrap();
        let nonce = fast.join().unwrap().unwrap();
        assert!(
            book.redeem(&nonce, READ, &mailbox(2), &fast_peer),
            "the later issue was purged as a challenge from the future"
        );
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
        let book = ChallengeBook::new(limits, clock, test_source()).unwrap();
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
        prefixes: test_prefixes(56),
    };

    fn fair_book() -> ChallengeBook {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        ChallengeBook::new(FAIR_LIMITS, clock, test_source()).unwrap()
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
        let book = ChallengeBook::new(FAIR_LIMITS, clock.clone(), test_source()).unwrap();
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
            let book = ChallengeBook::new(limits, clock.clone(), test_source()).unwrap();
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
            ChallengeBook::new(limits, clock, test_source()).err(),
            Some(ChallengeSetupError::TtlOverflowsClock { ttl: Duration::MAX })
        );
    }

    fn switchable_book() -> (Arc<SwitchableSource>, ChallengeBook) {
        let source = Arc::new(SwitchableSource::new(false));
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let book = ChallengeBook::new(LIMITS, clock, source.clone()).unwrap();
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
        source.set_failing(true);
        assert_eq!(book.issue(READ, &mailbox(1), &ask(&PeerId::random())), None);
        assert_eq!(book.open_challenges(), LIMITS.max_outstanding);
        // Every challenge issued before the failure is still good.
        for (peer, nonce) in &issued {
            assert!(book.redeem(nonce, READ, &mailbox(1), peer));
        }
        // The source recovers: issuing works again.
        source.set_failing(false);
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
        source.set_failing(true);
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
        let book = ChallengeBook::new(LIMITS, clock, Arc::new(Repeating)).unwrap();
        let peer = PeerId::random();
        assert!(book.issue(READ, &mailbox(1), &ask(&peer)).is_some());
        assert_eq!(book.issue(READ, &mailbox(1), &ask(&peer)), None);
        assert_eq!(book.open_challenges(), 1);
    }

    // The levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels"): the
    // caps of Rule G are 16 at the base, 16 at the `/48` and 64 at the `/32`.

    const RULE_G: ChallengeLimits = ChallengeLimits {
        ttl: Duration::from_secs(30),
        max_outstanding: 65_536,
        max_per_peer: 65_536,
        max_per_prefix: 16,
        prefixes: test_prefixes(56),
    };

    fn rule_g_book(ipv6_prefix_bits: u8) -> ChallengeBook {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let limits = ChallengeLimits {
            prefixes: test_prefixes(ipv6_prefix_bits),
            ..RULE_G
        };
        ChallengeBook::new(limits, clock, test_source()).unwrap()
    }

    /// The keys of the native source `2a00:<allocation>:<site>:<subnet>::1`, cut at a
    /// base prefix of `bits`; `subnet` is the fourth group of the address.
    fn native(bits: u8, allocation: u16, site: u16, subnet: u16) -> SourceKeys {
        let address = Ipv6Addr::new(0x2a00, allocation, site, subnet, 0, 0, 0, 1);
        PrefixLengths::new(32, bits)
            .unwrap()
            .keys_of_ip(IpAddr::V6(address))
    }

    /// The `/56` number `subnet` inside its `/48` (the top byte of the fourth group).
    fn base56(subnet: u16) -> u16 {
        subnet << 8
    }

    /// One challenge from `source`, asked by a peer of its own.
    fn issue_from(book: &ChallengeBook, source: SourceKeys) -> (PeerId, ChallengeNonce) {
        let peer = PeerId::random();
        let asker = Asker {
            peer,
            source: Some(source),
        };
        (peer, book.issue(READ, &mailbox(1), &asker).unwrap())
    }

    fn is_open(book: &ChallengeBook, issued: &(PeerId, ChallengeNonce)) -> bool {
        book.state().by_nonce.contains_key(&issued.1)
    }

    fn held_at(book: &ChallengeBook, source: SourceKeys, level: Level) -> usize {
        let prefix = prefix_at(source, level).unwrap();
        book.state().count_of(level, Group::Prefix(prefix))
    }

    fn open_count(book: &ChallengeBook, issued: &[(PeerId, ChallengeNonce)]) -> usize {
        issued.iter().filter(|one| is_open(book, one)).count()
    }

    /// A reader holds one challenge; the `attackers` issue in turn, up to 200 issues.
    /// The number of the issue after which the reader's challenge is gone, or `None`
    /// when it survives them all.
    fn issues_until_displaced(
        book: &ChallengeBook,
        reader: SourceKeys,
        attackers: &[SourceKeys],
    ) -> Option<usize> {
        let reader = issue_from(book, reader);
        (1..=200).find(|&issued| {
            let _ = issue_from(book, attackers[(issued - 1) % attackers.len()]);
            !is_open(book, &reader)
        })
    }

    #[test]
    fn a_lone_reader_is_displaced_by_fifteen_other_base_prefixes_of_its_site_and_not_by_fourteen() {
        let others = |count: u16| -> Vec<SourceKeys> {
            (1..=count)
                .map(|subnet| native(56, 1, 5, base56(subnet)))
                .collect()
        };
        let reader = native(56, 1, 5, 0);
        // The 16th issue meets a full /48 whose 16 groups all hold one: the reader's is oldest.
        let book = rule_g_book(56);
        assert_eq!(issues_until_displaced(&book, reader, &others(15)), Some(16));
        // With 14 others some attacker group holds two and is the heaviest, whatever they issue.
        let book = rule_g_book(56);
        assert_eq!(issues_until_displaced(&book, reader, &others(14)), None);
    }

    #[test]
    fn a_lone_reader_is_displaced_by_63_other_sites_of_its_allocation_and_not_by_62() {
        let others = |count: u16| -> Vec<SourceKeys> {
            (1..=count).map(|site| native(56, 1, site, 0)).collect()
        };
        let reader = native(56, 1, 0, 0);
        let book = rule_g_book(56);
        assert_eq!(issues_until_displaced(&book, reader, &others(63)), Some(64));
        let book = rule_g_book(56);
        assert_eq!(issues_until_displaced(&book, reader, &others(62)), None);
    }

    #[test]
    fn forty_base_prefixes_of_one_site_hold_at_most_sixteen_challenges_and_another_site_keeps_its_own()
     {
        let book = rule_g_book(56);
        let reader = issue_from(&book, native(56, 1, 9, 0));
        let mut flood = Vec::new();
        for subnet in 0..40 {
            for _ in 0..2 {
                flood.push(issue_from(&book, native(56, 1, 5, base56(subnet))));
            }
        }
        let flood_site = native(56, 1, 5, 0);
        assert_eq!(held_at(&book, flood_site, Level::Site), 16);
        assert_eq!(open_count(&book, &flood), 16);
        assert_eq!(flood.len() - open_count(&book, &flood), 64, "dropped");
        assert!(is_open(&book, &reader), "another /48 is not touched");
        assert_eq!(book.open_challenges(), 17);
        assert!(book.state().is_consistent());
    }

    #[test]
    fn a_full_site_drops_the_oldest_challenge_of_its_heaviest_base_prefix_and_nothing_outside_it() {
        let book = rule_g_book(56);
        let heavy = native(56, 1, 5, base56(0));
        let heavy_held: Vec<_> = (0..8).map(|_| issue_from(&book, heavy)).collect();
        let light: Vec<_> = (1..9)
            .map(|subnet| issue_from(&book, native(56, 1, 5, base56(subnet))))
            .collect();
        let outside: Vec<_> = [native(56, 1, 6, 0), native(56, 2, 5, 0)]
            .into_iter()
            .flat_map(|source| (0..3).map(move |_| source))
            .map(|source| issue_from(&book, source))
            .collect();
        assert_eq!(held_at(&book, heavy, Level::Site), 16);

        let newcomer = issue_from(&book, native(56, 1, 5, base56(40)));

        assert!(!is_open(&book, &heavy_held[0]), "the heaviest's oldest");
        assert_eq!(open_count(&book, &heavy_held), 7);
        assert_eq!(open_count(&book, &light), 8);
        assert_eq!(open_count(&book, &outside), 6, "nothing outside the /48");
        assert!(is_open(&book, &newcomer));
        assert_eq!(held_at(&book, heavy, Level::Site), 16);
        assert!(book.state().is_consistent());
    }

    #[test]
    fn a_full_site_with_tied_base_prefixes_drops_the_one_whose_oldest_challenge_is_oldest() {
        let book = rule_g_book(56);
        let (first, second, third) = (
            native(56, 1, 5, base56(0)),
            native(56, 1, 5, base56(1)),
            native(56, 1, 5, base56(2)),
        );
        // The second prefix holds the oldest challenge; the first and second tie at six.
        let second_held = [issue_from(&book, second), issue_from(&book, first)];
        let mut first_held = vec![second_held[1]];
        let mut more_second = vec![second_held[0]];
        for _ in 0..5 {
            first_held.push(issue_from(&book, first));
            more_second.push(issue_from(&book, second));
        }
        let rest: Vec<_> = (0..4).map(|_| issue_from(&book, third)).collect();
        assert_eq!(held_at(&book, first, Level::Site), 16);

        let _ = issue_from(&book, native(56, 1, 5, base56(3)));

        assert!(
            !is_open(&book, &more_second[0]),
            "the tie goes to the oldest"
        );
        assert_eq!(open_count(&book, &first_held), 6);
        assert_eq!(open_count(&book, &more_second), 5);
        assert_eq!(open_count(&book, &rest), 4);
    }

    /// Four sites of one `/32`, each full with sixteen base prefixes of one challenge,
    /// issued round by round so that site 2 holds the oldest challenge.
    fn full_allocation(book: &ChallengeBook) -> Vec<Vec<(PeerId, ChallengeNonce)>> {
        let mut held = vec![Vec::new(); 4];
        for subnet in 0..16 {
            for site in [2_u16, 0, 1, 3] {
                let source = native(56, 1, site, base56(subnet));
                held[usize::from(site)].push(issue_from(book, source));
            }
        }
        held
    }

    #[test]
    fn a_full_allocation_drops_inside_its_heaviest_site_the_one_with_the_oldest_challenge() {
        let book = rule_g_book(56);
        let held = full_allocation(&book);
        let allocation = native(56, 1, 0, 0);
        assert_eq!(held_at(&book, allocation, Level::Allocation), 64);

        let newcomer = issue_from(&book, native(56, 1, 4, 0));

        assert!(!is_open(&book, &held[2][0]), "site 2 holds the oldest");
        let open: Vec<usize> = held.iter().map(|site| open_count(&book, site)).collect();
        assert_eq!(open, [16, 16, 15, 16]);
        assert!(is_open(&book, &newcomer));
        assert_eq!(held_at(&book, allocation, Level::Allocation), 64);
        assert!(book.state().is_consistent());
    }

    #[test]
    fn a_site_that_fills_its_allocation_loses_its_own_challenge_and_no_other_site_loses_one() {
        let book = rule_g_book(56);
        let held = full_allocation(&book);

        let _ = issue_from(&book, native(56, 1, 0, base56(40)));

        let open: Vec<usize> = held.iter().map(|site| open_count(&book, site)).collect();
        assert_eq!(open, [15, 16, 16, 16], "the full /48 resolved first");
        assert!(!is_open(&book, &held[0][0]), "its own oldest");
        let allocation = native(56, 1, 0, 0);
        assert_eq!(held_at(&book, allocation, Level::Allocation), 64);
        assert_eq!(held_at(&book, allocation, Level::Site), 16);
    }

    #[test]
    fn a_full_base_prefix_drops_its_own_oldest_challenge_and_other_sites_keep_theirs() {
        let book = rule_g_book(56);
        let full = native(56, 1, 5, base56(0));
        let own: Vec<_> = (0..16).map(|_| issue_from(&book, full)).collect();
        let others: Vec<_> = [native(56, 1, 6, 0), native(56, 2, 5, 0)]
            .into_iter()
            .map(|source| issue_from(&book, source))
            .collect();

        let _ = issue_from(&book, full);

        assert!(!is_open(&book, &own[0]));
        assert_eq!(open_count(&book, &own), 15);
        assert_eq!(open_count(&book, &others), 2);
        assert_eq!(held_at(&book, full, Level::Base), 16);
    }

    #[test]
    fn at_sixty_four_bits_forty_prefixes_of_one_site_hold_sixteen_challenges() {
        let book = rule_g_book(64);
        let reader = issue_from(&book, native(64, 1, 9, 0));
        let flood: Vec<_> = (0..40)
            .flat_map(|subnet| [subnet, subnet])
            .map(|subnet| issue_from(&book, native(64, 1, 5, subnet)))
            .collect();
        assert_eq!(held_at(&book, native(64, 1, 5, 0), Level::Site), 16);
        assert_eq!(open_count(&book, &flood), 16);
        assert!(is_open(&book, &reader));
        assert!(book.state().is_consistent());
    }

    #[test]
    fn at_sixty_four_bits_a_full_base_prefix_drops_its_own_oldest_challenge() {
        let book = rule_g_book(64);
        let full = native(64, 1, 5, 0);
        let own: Vec<_> = (0..16).map(|_| issue_from(&book, full)).collect();
        let _ = issue_from(&book, full);
        assert!(!is_open(&book, &own[0]));
        assert_eq!(open_count(&book, &own), 15);
        assert_eq!(held_at(&book, full, Level::Base), 16);
    }

    #[test]
    fn at_forty_bits_a_full_base_drops_inside_its_heaviest_site() {
        let book = rule_g_book(40);
        // One /40: sites 0, 1 and 2 hold 6, 5 and 5, so the /40 is full and no /48 is.
        let counts = [6_u16, 5, 5];
        let held: Vec<Vec<_>> = counts
            .iter()
            .enumerate()
            .map(|(site, &count)| {
                let source = native(40, 1, u16::try_from(site).unwrap(), 0);
                (0..count).map(|_| issue_from(&book, source)).collect()
            })
            .collect();
        assert_eq!(held_at(&book, native(40, 1, 0, 0), Level::Base), 16);

        let _ = issue_from(&book, native(40, 1, 3, 0));

        assert!(!is_open(&book, &held[0][0]), "the heaviest /48's oldest");
        let open: Vec<usize> = held.iter().map(|site| open_count(&book, site)).collect();
        assert_eq!(open, [5, 5, 5]);
        assert_eq!(held_at(&book, native(40, 1, 0, 0), Level::Base), 16);
    }

    #[test]
    fn at_forty_bits_a_full_site_drops_its_own_oldest_challenge_and_frees_the_base_too() {
        let book = rule_g_book(40);
        let full = native(40, 1, 0, 0);
        let own: Vec<_> = (0..16).map(|_| issue_from(&book, full)).collect();

        let _ = issue_from(&book, full);

        assert!(!is_open(&book, &own[0]), "the /48 is the finest level");
        assert_eq!(open_count(&book, &own), 15);
        assert_eq!(held_at(&book, full, Level::Site), 16);
        assert_eq!(held_at(&book, full, Level::Base), 16);
    }

    fn restart_of(level: Level) {
        let book = rule_g_book(56);
        let source = native(56, 1, 5, 0);
        let issued: Vec<_> = (0..3).map(|_| issue_from(&book, source)).collect();
        assert_eq!(held_at(&book, source, level), 3);
        drop(book);

        let restarted = rule_g_book(56);
        assert_eq!(held_at(&restarted, source, level), 0);
        assert_eq!(restarted.open_challenges(), 0);
        for (peer, nonce) in &issued {
            assert!(!restarted.redeem(nonce, READ, &mailbox(1), peer));
        }
    }

    #[test]
    fn a_restart_empties_the_base_level() {
        restart_of(Level::Base);
    }

    #[test]
    fn a_restart_empties_the_site_level() {
        restart_of(Level::Site);
    }

    #[test]
    fn a_restart_empties_the_allocation_level() {
        restart_of(Level::Allocation);
    }

    #[test]
    fn the_level_caps_are_16_16_and_64_at_the_defaults_and_follow_the_limits() {
        let caps = |book: &ChallengeBook| Level::ALL.map(|level| book.level_caps.of(level));
        assert_eq!(caps(&rule_g_book(56)), [16, 16, 64]);
        let (_clock, small) = book();
        assert_eq!(caps(&small), [2, 2, 2], "at most half of the total of 4");
    }

    #[test]
    fn a_folded_ipv6_source_counts_as_its_ipv4_address_at_the_base_level_alone() {
        let book = rule_g_book(56);
        let keys_of = |text: &str| {
            let address: IpAddr = text.parse().unwrap();
            PrefixLengths::new(32, 56).unwrap().keys_of_ip(address)
        };
        let (v4, mapped) = (keys_of("203.0.113.9"), keys_of("::ffff:203.0.113.9"));
        assert_eq!((mapped.site, mapped.allocation), (None, None));
        let first: Vec<_> = (0..8).map(|_| issue_from(&book, v4)).collect();
        let second: Vec<_> = (0..8).map(|_| issue_from(&book, mapped)).collect();
        assert_eq!(held_at(&book, v4, Level::Base), 16, "one shared group");

        let _ = issue_from(&book, v4);

        assert!(!is_open(&book, &first[0]), "the 16th of the one address");
        assert_eq!(open_count(&book, &first) + open_count(&book, &second), 15);
    }

    #[test]
    fn a_source_with_one_level_keeps_the_base_cap_and_a_source_with_no_ip_the_shared_one() {
        let book = rule_g_book(56);
        let ipv4 = SourceKeys::single_level(SourcePrefix::V4(7));
        let own: Vec<_> = (0..17).map(|_| issue_from(&book, ipv4)).collect();
        assert_eq!(open_count(&book, &own), 16);
        assert!(!is_open(&book, &own[0]));
        for _ in 0..17 {
            let asker = Asker {
                peer: PeerId::random(),
                source: None,
            };
            assert!(book.issue(READ, &mailbox(1), &asker).is_some());
        }
        assert_eq!(book.open_challenges_for_source(&None), 16);
        assert!(book.state().is_consistent());
    }
}
