// SPDX-License-Identifier: AGPL-3.0-only
//! Rules of `Register` in [`SignedChallengeAuth`](super::SignedChallengeAuth),
//! with real `XEdDSA` keys, the in-memory registry and a clock moved by hand.
//! The wire and libp2p side is in `tests/register.rs`.

use std::{num::NonZeroU64, sync::Arc, time::Duration};

use libp2p::PeerId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::{ChallengeNonce, REGISTER_PROOF_DOMAIN, get_proof_message, register_proof_message},
    mailbox::{MAILBOX_PUBLIC_KEY_BYTES, MailboxId},
};

use super::SignedChallengeAuth;
use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth as _},
    challenge::ChallengeLimits,
    registration::{AdmissionPolicy, RegisterAuthRequest, RegisterDecision},
    registry::{MailboxRegistry as _, MemoryMailboxRegistry},
};

const LIMITS: ChallengeLimits = ChallengeLimits {
    ttl: Duration::from_secs(30),
    max_outstanding: 16,
    max_per_peer: 8,
};

fn open(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    }
}

fn sign(key: &DeviceAuthKey, message: &[u8]) -> Vec<u8> {
    key.sign(message).unwrap().as_bytes().to_vec()
}

struct Fixture {
    auth: SignedChallengeAuth,
    registry: Arc<MemoryMailboxRegistry>,
    clock: Arc<ManualClock>,
    node_peer: PeerId,
    requester: PeerId,
}

impl Fixture {
    fn new(admission: AdmissionPolicy) -> Self {
        let registry = Arc::new(MemoryMailboxRegistry::new());
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let auth = SignedChallengeAuth::new(registry.clone(), clock.clone(), LIMITS)
            .unwrap()
            .with_admission(admission);
        Self {
            auth,
            registry,
            clock,
            node_peer: PeerId::random(),
            requester: PeerId::random(),
        }
    }

    fn challenge(&self, mailbox: &MailboxId) -> ChallengeNonce {
        self.auth.issue_challenge(mailbox, &self.requester).unwrap()
    }

    /// What an honest registrant signs for this node.
    fn message(
        &self,
        mailbox: &MailboxId,
        public_key: &[u8; MAILBOX_PUBLIC_KEY_BYTES],
        nonce: &ChallengeNonce,
    ) -> Vec<u8> {
        register_proof_message(&self.node_peer.to_bytes(), mailbox, public_key, nonce).unwrap()
    }

    fn decide(
        &self,
        mailbox: &MailboxId,
        public_key: &[u8; MAILBOX_PUBLIC_KEY_BYTES],
        proof: &[u8],
        nonce: &ChallengeNonce,
    ) -> RegisterDecision {
        let request = RegisterAuthRequest::new(
            mailbox,
            public_key,
            proof,
            nonce,
            &self.node_peer,
            &self.requester,
        );
        self.auth.register_mailbox(&request)
    }

    /// The honest flow: challenge, sign with `key`, register `key`.
    fn honest_register(&self, mailbox: &MailboxId, key: &DeviceAuthKey) -> RegisterDecision {
        let public_key = key.public_key().unwrap().serialize();
        let nonce = self.challenge(mailbox);
        let proof = sign(key, &self.message(mailbox, &public_key, &nonce));
        self.decide(mailbox, &public_key, &proof, &nonce)
    }
}

fn mailbox(n: u8) -> MailboxId {
    MailboxId::new([n; 32])
}

fn new_key() -> DeviceAuthKey {
    DeviceAuthKey::generate().unwrap()
}

#[test]
fn a_node_that_was_not_opened_registers_nobody() {
    let fx = Fixture::new(AdmissionPolicy::Closed);
    assert_eq!(
        fx.honest_register(&mailbox(1), &new_key()),
        RegisterDecision::Closed
    );
    assert_eq!(fx.registry.read_key(&mailbox(1)).unwrap(), None);
}

#[test]
fn the_owner_signing_a_fresh_challenge_registers_the_key() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    assert_eq!(
        fx.honest_register(&mailbox(1), &key),
        RegisterDecision::Registered
    );
    assert_eq!(
        fx.registry.read_key(&mailbox(1)).unwrap(),
        Some(key.public_key().unwrap())
    );
}

#[test]
fn registering_the_same_key_again_succeeds_without_change() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    fx.honest_register(&mailbox(1), &key);
    assert_eq!(
        fx.honest_register(&mailbox(1), &key),
        RegisterDecision::AlreadyRegistered
    );
}

#[test]
fn registering_an_existing_mailbox_with_another_key_is_a_conflict() {
    let fx = Fixture::new(open(10));
    let owner = new_key();
    fx.honest_register(&mailbox(1), &owner);
    // The intruder holds its own key, so the proof of possession is valid.
    assert_eq!(
        fx.honest_register(&mailbox(1), &new_key()),
        RegisterDecision::KeyConflict
    );
    assert_eq!(
        fx.registry.read_key(&mailbox(1)).unwrap(),
        Some(owner.public_key().unwrap())
    );
}

#[test]
fn over_the_quota_a_new_mailbox_is_refused_and_nothing_is_evicted() {
    let fx = Fixture::new(open(2));
    let keys = [new_key(), new_key(), new_key()];
    assert_eq!(
        fx.honest_register(&mailbox(1), &keys[0]),
        RegisterDecision::Registered
    );
    assert_eq!(
        fx.honest_register(&mailbox(2), &keys[1]),
        RegisterDecision::Registered
    );
    assert_eq!(
        fx.honest_register(&mailbox(3), &keys[2]),
        RegisterDecision::QuotaExceeded
    );
    assert_eq!(fx.registry.read_key(&mailbox(3)).unwrap(), None);
    for (n, key) in [(1_u8, &keys[0]), (2, &keys[1])] {
        assert_eq!(
            fx.registry.read_key(&mailbox(n)).unwrap(),
            Some(key.public_key().unwrap())
        );
    }
    // The quota does not stop an existing owner from registering again.
    assert_eq!(
        fx.honest_register(&mailbox(1), &keys[0]),
        RegisterDecision::AlreadyRegistered
    );
}

#[test]
fn a_signature_by_a_key_other_than_the_registered_one_is_denied() {
    let fx = Fixture::new(open(10));
    let claimed = new_key().public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&new_key(), &fx.message(&mailbox(1), &claimed, &nonce));
    assert_eq!(
        fx.decide(&mailbox(1), &claimed, &proof, &nonce),
        RegisterDecision::Denied
    );
    assert_eq!(fx.registry.read_key(&mailbox(1)).unwrap(), None);
}

#[test]
fn a_signature_that_names_another_key_than_the_request_is_denied() {
    let fx = Fixture::new(open(10));
    let (signer, claimed) = (new_key(), new_key());
    let signed_key = signer.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&signer, &fx.message(&mailbox(1), &signed_key, &nonce));
    // The request carries a key the signer did not sign for.
    let claimed_key = claimed.public_key().unwrap().serialize();
    assert_eq!(
        fx.decide(&mailbox(1), &claimed_key, &proof, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn a_public_key_that_is_not_canonical_is_denied() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let good = key.public_key().unwrap().serialize();
    let mut wrong_type = good;
    wrong_type[0] = 6;
    for bad in [wrong_type, [0; MAILBOX_PUBLIC_KEY_BYTES]] {
        let nonce = fx.challenge(&mailbox(1));
        let proof = sign(&key, &fx.message(&mailbox(1), &bad, &nonce));
        assert_eq!(
            fx.decide(&mailbox(1), &bad, &proof, &nonce),
            RegisterDecision::Denied
        );
    }
    assert_eq!(fx.registry.read_key(&mailbox(1)).unwrap(), None);
}

#[test]
fn a_proof_made_for_another_node_is_denied() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let elsewhere = PeerId::random();
    let message =
        register_proof_message(&elsewhere.to_bytes(), &mailbox(1), &public_key, &nonce).unwrap();
    let proof = sign(&key, &message);
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn a_get_proof_cannot_be_replayed_as_a_register_proof() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let get_message = get_proof_message(&fx.node_peer.to_bytes(), &mailbox(1), &nonce).unwrap();
    let proof = sign(&key, &get_message);
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn a_register_proof_cannot_be_replayed_as_a_get_proof() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    assert_eq!(
        fx.honest_register(&mailbox(1), &key),
        RegisterDecision::Registered
    );
    // A signature over the register message, presented as a read proof under a
    // fresh challenge of the same mailbox.
    let nonce = fx.challenge(&mailbox(1));
    let register_message = fx.message(&mailbox(1), &public_key, &nonce);
    let proof = sign(&key, &register_message);
    let mailbox_id = mailbox(1);
    let request = GetAuthRequest::new(&mailbox_id, &proof, &nonce, &fx.node_peer, &fx.requester);
    assert_eq!(fx.auth.authorize_get(&request), AuthDecision::Deny);
}

#[test]
fn a_signature_without_the_domain_prefix_is_denied() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let message = fx.message(&mailbox(1), &public_key, &nonce);
    let unprefixed = message.strip_prefix(REGISTER_PROOF_DOMAIN).unwrap();
    let proof = sign(&key, unprefixed);
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn a_challenge_is_single_use_for_registration() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&key, &fx.message(&mailbox(1), &public_key, &nonce));
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Registered
    );
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn a_challenge_issued_to_another_peer_is_denied_and_stays_usable_by_its_owner() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&key, &fx.message(&mailbox(1), &public_key, &nonce));
    let thief = PeerId::random();
    let mailbox_id = mailbox(1);
    let stolen = RegisterAuthRequest::new(
        &mailbox_id,
        &public_key,
        &proof,
        &nonce,
        &fx.node_peer,
        &thief,
    );
    // Even a perfect proof does not help the thief, and it registers nothing.
    assert_eq!(fx.auth.register_mailbox(&stolen), RegisterDecision::Denied);
    assert_eq!(fx.registry.read_key(&mailbox(1)).unwrap(), None);
    // The owner's challenge was not spent.
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Registered
    );
}

#[test]
fn a_challenge_issued_to_another_peer_is_denied_before_the_admission_check() {
    // A closed node answers `Closed` to a valid challenge; a stolen one must
    // not even reach that answer.
    let fx = Fixture::new(AdmissionPolicy::Closed);
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&key, &fx.message(&mailbox(1), &public_key, &nonce));
    let thief = PeerId::random();
    let mailbox_id = mailbox(1);
    let stolen = RegisterAuthRequest::new(
        &mailbox_id,
        &public_key,
        &proof,
        &nonce,
        &fx.node_peer,
        &thief,
    );
    assert_eq!(fx.auth.register_mailbox(&stolen), RegisterDecision::Denied);
}

#[test]
fn a_failed_attempt_spends_the_challenge() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let message = fx.message(&mailbox(1), &public_key, &nonce);
    let wrong = sign(&new_key(), &message);
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &wrong, &nonce),
        RegisterDecision::Denied
    );
    let right = sign(&key, &message);
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &right, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn an_expired_challenge_is_denied() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&key, &fx.message(&mailbox(1), &public_key, &nonce));
    fx.clock.advance(LIMITS.ttl);
    assert_eq!(
        fx.decide(&mailbox(1), &public_key, &proof, &nonce),
        RegisterDecision::Denied
    );
}

#[test]
fn a_challenge_issued_for_one_mailbox_does_not_register_another() {
    let fx = Fixture::new(open(10));
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = fx.challenge(&mailbox(1));
    let proof = sign(&key, &fx.message(&mailbox(2), &public_key, &nonce));
    assert_eq!(
        fx.decide(&mailbox(2), &public_key, &proof, &nonce),
        RegisterDecision::Denied
    );
    assert_eq!(fx.registry.read_key(&mailbox(2)).unwrap(), None);
}

#[test]
fn a_malformed_proof_is_denied() {
    let fx = Fixture::new(open(10));
    let public_key = new_key().public_key().unwrap().serialize();
    for proof in [&[][..], &[0; 63][..], &[0; 65][..], &[0xFF; 64][..]] {
        let nonce = fx.challenge(&mailbox(1));
        assert_eq!(
            fx.decide(&mailbox(1), &public_key, proof, &nonce),
            RegisterDecision::Denied
        );
    }
}

#[test]
fn a_failing_registry_is_an_internal_error_not_a_denial() {
    use pigeon_crypto::device_auth::DeviceAuthPublicKey;

    use crate::{
        registry::{MailboxRegistry, RegisterOutcome},
        store::StoreError,
    };

    struct Broken;
    impl MailboxRegistry for Broken {
        fn register(
            &self,
            _: &MailboxId,
            _: &DeviceAuthPublicKey,
        ) -> Result<RegisterOutcome, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn register_within_quota(
            &self,
            _: &MailboxId,
            _: &DeviceAuthPublicKey,
            _: u64,
        ) -> Result<RegisterOutcome, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn read_key(&self, _: &MailboxId) -> Result<Option<DeviceAuthPublicKey>, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }

        fn mailbox_count(&self) -> Result<u64, StoreError> {
            Err(StoreError::from(rusqlite::Error::InvalidQuery))
        }
    }
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let auth = SignedChallengeAuth::new(Arc::new(Broken), clock, LIMITS)
        .unwrap()
        .with_admission(open(10));
    let (node_peer, requester) = (PeerId::random(), PeerId::random());
    let key = new_key();
    let public_key = key.public_key().unwrap().serialize();
    let nonce = auth.issue_challenge(&mailbox(1), &requester).unwrap();
    let message =
        register_proof_message(&node_peer.to_bytes(), &mailbox(1), &public_key, &nonce).unwrap();
    let proof = sign(&key, &message);
    let id = mailbox(1);
    let request =
        RegisterAuthRequest::new(&id, &public_key, &proof, &nonce, &node_peer, &requester);
    assert_eq!(auth.register_mailbox(&request), RegisterDecision::Internal);
}
