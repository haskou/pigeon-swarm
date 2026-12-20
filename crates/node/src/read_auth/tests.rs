// SPDX-License-Identifier: AGPL-3.0-only
//! The read rule of ADR 0021 section 2.4 with real mailbox keys, real
//! registrations, real `XEdDSA` signatures and the real challenge book. The
//! rules that were tests of the retired device-key reader (single use, expiry,
//! binding to the peer and to the node, domain separation, one answer for an
//! unknown mailbox, no lookup before a valid challenge) are restored here for
//! the mailbox key.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_platform::clock::ManualClock;

use super::*;
use crate::nonce_source::tests::test_source;
use crate::{
    challenge::{ChallengeLimits, test_prefixes},
    connection_gate::{SourceKeys, SourcePrefix},
    registry::{
        Admission, MemoryMailboxRegistry, RegisterOutcome, StoredFloor,
        tests::{Owner, fresh_write_public_key, open},
    },
    store::StoreError,
};

const LIMITS: ChallengeLimits = ChallengeLimits {
    ttl: Duration::from_secs(30),
    max_outstanding: 16,
    max_per_peer: 8,
    max_per_prefix: 8,
    prefixes: test_prefixes(56),
};

/// Counts how many times the port looked a registration up.
struct CountingRegistry {
    inner: MemoryMailboxRegistry,
    lookups: AtomicUsize,
}

impl CountingRegistry {
    fn new() -> Self {
        Self {
            inner: MemoryMailboxRegistry::new(),
            lookups: AtomicUsize::new(0),
        }
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl MailboxRegistry for CountingRegistry {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        self.inner.register(record, admission)
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.registration(mailbox_id)
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        self.inner.remove(mailbox_id)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        self.inner.floor(mailbox_id)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        self.inner.mailbox_count()
    }
}

/// A registry that cannot answer.
struct BrokenRegistry;

impl MailboxRegistry for BrokenRegistry {
    fn register(
        &self,
        _: &MailboxRegistration,
        _: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        Err(StoreError::from(rusqlite::Error::InvalidQuery))
    }

    fn registration(&self, _: &MailboxId) -> Result<Option<MailboxRegistration>, StoreError> {
        Err(StoreError::from(rusqlite::Error::InvalidQuery))
    }

    fn remove(&self, _: &MailboxId) -> Result<bool, StoreError> {
        Err(StoreError::from(rusqlite::Error::InvalidQuery))
    }

    fn floor(&self, _: &MailboxId) -> Result<StoredFloor, StoreError> {
        Err(StoreError::from(rusqlite::Error::InvalidQuery))
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        Err(StoreError::from(rusqlite::Error::InvalidQuery))
    }
}

/// A node with two registered mailboxes of two owners and one reader peer.
struct Fixture {
    auth: MailboxReadAuth,
    challenges: Arc<ChallengeBook>,
    clock: Arc<ManualClock>,
    node_peer: PeerId,
    reader: PeerId,
    owner: Owner,
    sibling: Owner,
}

impl Fixture {
    fn new() -> Self {
        Self::with_registry(Arc::new(MemoryMailboxRegistry::new()))
    }

    fn with_registry(registry: Arc<dyn MailboxRegistry>) -> Self {
        let (owner, sibling) = (Owner::new(), Owner::new());
        for each in [&owner, &sibling] {
            // A broken registry refuses the setup write; the tests that use one
            // do not need a registration.
            let _ = registry.register(&each.record(1), open(4));
        }
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let challenges =
            Arc::new(ChallengeBook::new(LIMITS, clock.clone(), test_source()).unwrap());
        Self {
            auth: MailboxReadAuth::new(registry, challenges.clone()).unwrap(),
            challenges,
            clock,
            node_peer: PeerId::random(),
            reader: PeerId::random(),
            owner,
            sibling,
        }
    }

    /// The reader as the book counts it: its peer id and one source prefix.
    fn asker(&self) -> Asker {
        Asker {
            peer: self.reader,
            source: Some(SourceKeys::single_level(SourcePrefix::V4(1))),
        }
    }

    fn challenge_for(&self, mailbox: &MailboxId) -> ChallengeNonce {
        self.auth.issue_challenge(mailbox, &self.asker()).unwrap()
    }

    fn decide(&self, mailbox: &MailboxId, proof: &[u8], nonce: &ChallengeNonce) -> AuthDecision {
        let request = GetAuthRequest::new(mailbox, proof, nonce, &self.node_peer, &self.reader);
        self.auth.authorize_get(&request)
    }

    /// The honest flow: challenge, sign with the owner's mailbox key, get.
    fn honest_get(&self) -> AuthDecision {
        let mailbox = self.owner.id();
        let nonce = self.challenge_for(&mailbox);
        let proof = self.owner.read_proof(&self.node_peer, &nonce);
        self.decide(&mailbox, &proof, &nonce)
    }
}

#[test]
fn the_owner_signing_a_fresh_challenge_may_read() {
    assert_eq!(Fixture::new().honest_get(), AuthDecision::Allow);
}

#[test]
fn each_honest_read_needs_its_own_challenge() {
    let fx = Fixture::new();
    assert_eq!(fx.honest_get(), AuthDecision::Allow);
    assert_eq!(fx.honest_get(), AuthDecision::Allow);
}

#[test]
fn a_signature_by_another_mailbox_key_is_denied() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let stranger = Owner::new();
    let proof = stranger.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_reused_challenge_is_denied_even_with_a_valid_signature() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Allow);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_different_valid_signature_of_the_same_challenge_is_still_one_use() {
    // XEdDSA is randomized: two signatures of one message differ in bytes and
    // both verify. Replay protection must not depend on those bytes.
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let first = fx.owner.read_proof(&fx.node_peer, &nonce);
    let second = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_ne!(first, second, "signatures are randomized");
    assert_eq!(fx.decide(&mailbox, &first, &nonce), AuthDecision::Allow);
    assert_eq!(fx.decide(&mailbox, &second, &nonce), AuthDecision::Deny);
}

#[test]
fn a_failed_attempt_spends_the_challenge() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let wrong = Owner::new().read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &wrong, &nonce), AuthDecision::Deny);
    let right = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &right, &nonce), AuthDecision::Deny);
}

#[test]
fn a_challenge_is_good_until_the_time_to_live_and_not_at_it() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    fx.clock
        .advance(LIMITS.ttl.checked_sub(Duration::from_secs(1)).unwrap());
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Allow);

    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    fx.clock.advance(LIMITS.ttl);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_challenge_issued_to_another_peer_is_denied_and_stays_usable_by_its_owner() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    let thief = PeerId::random();
    let stolen = GetAuthRequest::new(&mailbox, &proof, &nonce, &fx.node_peer, &thief);
    // Even a perfect proof does not help the thief, and it does not spend the
    // owner's challenge.
    assert_eq!(fx.auth.authorize_get(&stolen), AuthDecision::Deny);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Allow);
}

#[test]
fn a_challenge_never_issued_is_denied() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let invented = ChallengeNonce::new([0x42; 32]);
    let proof = fx.owner.read_proof(&fx.node_peer, &invented);
    assert_eq!(fx.decide(&mailbox, &proof, &invented), AuthDecision::Deny);
}

#[test]
fn a_challenge_for_one_mailbox_does_not_open_another() {
    let fx = Fixture::new();
    let (mailbox, sibling) = (fx.owner.id(), fx.sibling.id());
    // Issued for the owner's mailbox, answered by the sibling's owner for the
    // sibling's mailbox (a valid proof of its own key): not the challenge's
    // subject.
    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.sibling.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&sibling, &proof, &nonce), AuthDecision::Deny);
    // And the owner's own proof under a challenge issued for the sibling.
    let nonce = fx.challenge_for(&sibling);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_proof_made_for_another_node_is_denied() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let elsewhere = PeerId::random();
    let proof = fx.owner.read_proof(&elsewhere, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_signature_of_the_same_key_under_another_domain_is_denied() {
    // The owner's registration signature is a valid `XEdDSA` signature by the
    // same key, under `pigeon.mailbox-keys.v1`: it must not read.
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let nonce = fx.challenge_for(&mailbox);
    let record = fx.owner.record_for(2, &fresh_write_public_key());
    let proof = *record.signature().as_bytes();
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_challenge_of_another_purpose_does_not_open_a_mailbox() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    // An intro read challenge whose subject happens to be the mailbox id.
    let nonce = fx
        .challenges
        .issue(ChallengePurpose::IntroRead, mailbox.as_bytes(), &fx.asker())
        .unwrap();
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn an_unknown_mailbox_is_denied_like_a_bad_proof_and_still_gets_a_challenge() {
    let fx = Fixture::new();
    let stranger = Owner::new();
    let unknown = stranger.id();
    let nonce = fx.auth.issue_challenge(&unknown, &fx.asker()).unwrap();
    let proof = stranger.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&unknown, &proof, &nonce), AuthDecision::Deny);
    // The challenge was spent even though the mailbox has no registration.
    assert_eq!(fx.challenges.open_challenges(), 0);
}

#[test]
fn a_mailbox_with_only_a_tombstone_is_denied_like_an_unknown_one() {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let fx = Fixture::with_registry(registry.clone());
    let mailbox = fx.owner.id();
    assert!(registry.remove(&mailbox).unwrap());
    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
}

#[test]
fn a_get_without_a_valid_challenge_costs_no_registry_lookup() {
    let registry = Arc::new(CountingRegistry::new());
    let fx = Fixture::with_registry(registry.clone());
    let (mailbox, sibling) = (fx.owner.id(), fx.sibling.id());

    // A good read looks the registration up once, and spends its challenge.
    let nonce = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Allow);
    assert_eq!(registry.lookups(), 1);

    // Spent, never issued, expired, issued-for-another-mailbox and
    // issued-to-another-peer challenges are denied before any lookup.
    assert_eq!(fx.decide(&mailbox, &proof, &nonce), AuthDecision::Deny);
    let invented = ChallengeNonce::new([0x42; 32]);
    let invented_proof = fx.owner.read_proof(&fx.node_peer, &invented);
    assert_eq!(
        fx.decide(&mailbox, &invented_proof, &invented),
        AuthDecision::Deny
    );
    let stale = fx.challenge_for(&mailbox);
    let stale_proof = fx.owner.read_proof(&fx.node_peer, &stale);
    fx.clock.advance(LIMITS.ttl);
    assert_eq!(
        fx.decide(&mailbox, &stale_proof, &stale),
        AuthDecision::Deny
    );
    let for_mailbox = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &for_mailbox);
    assert_eq!(
        fx.decide(&sibling, &proof, &for_mailbox),
        AuthDecision::Deny
    );
    let foreign = fx.challenge_for(&mailbox);
    let proof = fx.owner.read_proof(&fx.node_peer, &foreign);
    let thief = PeerId::random();
    let stolen = GetAuthRequest::new(&mailbox, &proof, &foreign, &fx.node_peer, &thief);
    assert_eq!(fx.auth.authorize_get(&stolen), AuthDecision::Deny);
    assert_eq!(registry.lookups(), 1, "no lookup without a valid challenge");

    // Control: a valid challenge with a wrong signature does reach the registry.
    let nonce = fx.challenge_for(&mailbox);
    let wrong = Owner::new().read_proof(&fx.node_peer, &nonce);
    assert_eq!(fx.decide(&mailbox, &wrong, &nonce), AuthDecision::Deny);
    assert_eq!(registry.lookups(), 2);
}

#[test]
fn malformed_proofs_are_denied() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    for len in [0_usize, 1, 63, 65, 1024] {
        let nonce = fx.challenge_for(&mailbox);
        assert_eq!(
            fx.decide(&mailbox, &vec![0x5A; len], &nonce),
            AuthDecision::Deny,
            "length {len}"
        );
    }
    let nonce = fx.challenge_for(&mailbox);
    assert_eq!(
        fx.decide(&mailbox, &[0; 64], &nonce),
        AuthDecision::Deny,
        "all zero signature"
    );
}

#[test]
fn a_flipped_bit_anywhere_in_the_signature_is_denied() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    for bit in (0..64 * 8).step_by(37) {
        let nonce = fx.challenge_for(&mailbox);
        let mut proof = fx.owner.read_proof(&fx.node_peer, &nonce);
        proof[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            fx.decide(&mailbox, &proof, &nonce),
            AuthDecision::Deny,
            "bit {bit}"
        );
    }
}

#[test]
fn a_failing_registry_denies_the_get() {
    let fx = Fixture::with_registry(Arc::new(BrokenRegistry));
    // The setup write failed, so the owner cannot read: and the answer is the
    // same denial, not an error that tells the registry is down.
    assert_eq!(fx.honest_get(), AuthDecision::Deny);
}

#[test]
fn a_mailbox_read_challenge_counts_under_the_source_prefix_of_the_connection() {
    let fx = Fixture::new();
    let mailbox = fx.owner.id();
    let from = |prefix: u32| Asker {
        peer: PeerId::random(),
        source: Some(SourceKeys::single_level(SourcePrefix::V4(prefix))),
    };
    for _ in 0..3 {
        fx.auth.issue_challenge(&mailbox, &from(7)).unwrap();
    }
    fx.auth.issue_challenge(&mailbox, &from(8)).unwrap();
    let sourceless = Asker {
        peer: PeerId::random(),
        source: None,
    };
    fx.auth.issue_challenge(&mailbox, &sourceless).unwrap();

    let book = &fx.challenges;
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(7))),
        3
    );
    assert_eq!(
        book.open_challenges_for_source(&Some(SourcePrefix::V4(8))),
        1
    );
    assert_eq!(book.open_challenges_for_source(&None), 1);
}
