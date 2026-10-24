// SPDX-License-Identifier: AGPL-3.0-only
//! [`MailboxAuth`] over `pigeon-crypto`: a `Get` is allowed only with a fresh
//! one-time challenge signed by the mailbox's registered device key.
//!
//! The flow (spec §4.5, "reading needs signing a challenge"):
//!
//! 1. The reader asks for a challenge; the node issues a random nonce from its
//!    [`ChallengeBook`], for any mailbox id.
//! 2. The reader signs [`get_proof_message`] (domain prefix, this node's peer
//!    id, the mailbox id, the nonce) with the mailbox's `XEdDSA` key and sends
//!    the signature as `auth_proof` with the nonce.
//! 3. The node spends the nonce, looks up the registered key and verifies.
//!
//! Registering a mailbox (PS-123) uses the same challenges: the registrant signs
//! `register_proof_message` (domain prefix, this node's peer id, the mailbox id,
//! the public key it registers, the nonce) with the private half of that key,
//! which proves it holds the key. The node then applies its
//! [`AdmissionPolicy`] and the mailbox quota.
//!
//! Decisions that matter for security:
//!
//! - **Replay protection is the nonce.** A signature is never used as a key,
//!   a cache entry or a dedupe record: `XEdDSA` signatures are randomized and
//!   malleable, so two different byte strings can be valid proofs of the same
//!   challenge. The single-use nonce makes the second one useless anyway.
//! - **The nonce is spent first.** A wrong signature burns the challenge, so
//!   one challenge gives one verification attempt.
//! - **A challenge belongs to the peer it was issued to.** The book compares
//!   the issuing peer with `remote_peer`, the peer the transport authenticated.
//!   Another peer is denied and does not spend the challenge: a thief gains
//!   nothing and cannot burn the owner's attempt.
//! - **One answer for every failure.** Unknown mailbox, expired or reused
//!   challenge, malformed or wrong signature all return [`AuthDecision::Deny`].
//! - **No work for a challenge that is not valid.** A `Get` whose challenge is
//!   unknown, spent, expired, for another mailbox or issued to another peer is
//!   denied at once, without
//!   a registry lookup or a verification: the sender chose that case, so the
//!   shortcut tells it nothing about the mailbox.
//! - **Unknown mailbox costs the same as a bad signature.** Once the challenge
//!   is valid, the signature is verified even when the mailbox has no key,
//!   against a stand-in key, so the time taken does not tell the two cases
//!   apart.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::{
    clock::Clock,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature},
    error::CryptoError,
};
use pigeon_proto::{
    challenge::{ChallengeNonce, get_proof_message, register_proof_message},
    mailbox::MailboxId,
    mailbox_v1::ChallengePurpose,
};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    challenge::{ChallengeBook, ChallengeLimits, ChallengeSetupError},
    registration::{AdmissionPolicy, RegisterAuthRequest, RegisterDecision},
    registry::{MailboxRegistry, RegisterOutcome},
};

/// The port could not be built.
#[derive(Debug, thiserror::Error)]
pub enum AuthSetupError {
    /// The stand-in key could not be generated.
    #[error("cannot generate the stand-in key: {0}")]
    StandInKey(#[from] CryptoError),
    /// The challenge limits do not work with the clock.
    #[error(transparent)]
    Challenges(#[from] ChallengeSetupError),
}

/// Challenge-and-signature implementation of the [`MailboxAuth`] port.
pub struct SignedChallengeAuth {
    registry: Arc<dyn MailboxRegistry>,
    challenges: ChallengeBook,
    /// Verified against when the mailbox is unknown, so that case costs the
    /// same as a wrong signature. Its private half was dropped at creation.
    stand_in_key: DeviceAuthPublicKey,
    /// Who may register new mailboxes; closed unless the owner opted in.
    admission: AdmissionPolicy,
}

impl SignedChallengeAuth {
    /// Builds the port over `registry`, reading the time from `clock`.
    ///
    /// # Errors
    /// [`AuthSetupError::StandInKey`] when the system random source fails;
    /// [`AuthSetupError::Challenges`] when the time to live overflows the clock.
    pub fn new(
        registry: Arc<dyn MailboxRegistry>,
        clock: Arc<dyn Clock>,
        limits: ChallengeLimits,
    ) -> Result<Self, AuthSetupError> {
        Ok(Self {
            registry,
            challenges: ChallengeBook::new(limits, clock)?,
            stand_in_key: DeviceAuthKey::generate()?.public_key()?,
            admission: AdmissionPolicy::Closed,
        })
    }

    /// Sets the admission policy for `Register` (closed unless this is called).
    #[must_use]
    pub const fn with_admission(mut self, admission: AdmissionPolicy) -> Self {
        self.admission = admission;
        self
    }

    /// The registered key of the mailbox. A failing registry reads as "no key"
    /// (the `Get` is denied); the failure is logged for the operator.
    fn registered_key(&self, mailbox_id: &MailboxId) -> Option<DeviceAuthPublicKey> {
        match self.registry.read_key(mailbox_id) {
            Ok(key) => key,
            Err(err) => {
                tracing::error!(%err, "mailbox registry lookup failed; denying the get");
                None
            }
        }
    }
}

/// Checks `proof` as the signature of the `Get` challenge under `key`.
fn signature_verifies(
    key: &DeviceAuthPublicKey,
    proof: &[u8],
    node_peer: &PeerId,
    mailbox_id: &MailboxId,
    nonce: &ChallengeNonce,
) -> bool {
    let Ok(signature) = DeviceAuthSignature::from_bytes(proof) else {
        return false;
    };
    let Ok(message) = get_proof_message(&node_peer.to_bytes(), mailbox_id, nonce) else {
        return false;
    };
    key.verify(&message, &signature).is_ok()
}

/// Checks the proof of possession of a `Register`: the request's key must be a
/// canonical device authentication key and `proof` its signature over the
/// register message for this node. Returns the checked key.
fn proof_of_possession(request: &RegisterAuthRequest<'_>) -> Option<DeviceAuthPublicKey> {
    let key = DeviceAuthPublicKey::from_serialized(request.public_key).ok()?;
    let signature = DeviceAuthSignature::from_bytes(request.proof).ok()?;
    let message = register_proof_message(
        &request.local_peer.to_bytes(),
        request.mailbox_id,
        request.public_key,
        request.challenge_nonce,
    )
    .ok()?;
    key.verify(&message, &signature).ok().map(|()| key)
}

impl MailboxAuth for SignedChallengeAuth {
    fn issue_challenge(
        &self,
        mailbox_id: &MailboxId,
        requester: &PeerId,
    ) -> Option<ChallengeNonce> {
        self.challenges.issue(
            ChallengePurpose::MailboxRead,
            mailbox_id.as_bytes(),
            requester,
        )
    }

    fn authorize_get(&self, request: &GetAuthRequest<'_>) -> AuthDecision {
        // The nonce is spent first; with no valid challenge for this peer there
        // is nothing to look up or verify.
        if !self.challenges.redeem(
            request.challenge_nonce,
            ChallengePurpose::MailboxRead,
            request.mailbox_id.as_bytes(),
            request.remote_peer,
        ) {
            return AuthDecision::Deny;
        }
        let registered_key = self.registered_key(request.mailbox_id);
        let signature_is_valid = signature_verifies(
            registered_key.as_ref().unwrap_or(&self.stand_in_key),
            request.auth_proof,
            request.local_peer,
            request.mailbox_id,
            request.challenge_nonce,
        );
        if registered_key.is_some() && signature_is_valid {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny
        }
    }

    fn register_mailbox(&self, request: &RegisterAuthRequest<'_>) -> RegisterDecision {
        // The nonce is spent first, like for a `Get`.
        if !self.challenges.redeem(
            request.challenge_nonce,
            ChallengePurpose::MailboxRead,
            request.mailbox_id.as_bytes(),
            request.remote_peer,
        ) {
            return RegisterDecision::Denied;
        }
        // Admission is the owner's public policy; telling a requester that the
        // node is closed reveals nothing about any mailbox.
        let AdmissionPolicy::Open { max_mailboxes } = self.admission else {
            return RegisterDecision::Closed;
        };
        let Some(key) = proof_of_possession(request) else {
            return RegisterDecision::Denied;
        };
        match self
            .registry
            .register_within_quota(request.mailbox_id, &key, max_mailboxes.get())
        {
            Ok(RegisterOutcome::Registered) => RegisterDecision::Registered,
            Ok(RegisterOutcome::AlreadyRegistered) => RegisterDecision::AlreadyRegistered,
            Ok(RegisterOutcome::KeyConflict) => RegisterDecision::KeyConflict,
            Ok(RegisterOutcome::QuotaExceeded) => RegisterDecision::QuotaExceeded,
            Err(err) => {
                tracing::error!(%err, "mailbox registration failed");
                RegisterDecision::Internal
            }
        }
    }
}

#[cfg(test)]
mod register_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pigeon_platform::clock::ManualClock;
    use pigeon_proto::{challenge::GET_PROOF_DOMAIN, mailbox::MAX_AUTH_PROOF_BYTES};

    use super::*;
    use crate::{
        registry::{MemoryMailboxRegistry, RegisterOutcome},
        store::StoreError,
    };

    const LIMITS: ChallengeLimits = ChallengeLimits {
        ttl: Duration::from_secs(30),
        max_outstanding: 16,
        max_per_peer: 8,
    };

    fn sign(key: &DeviceAuthKey, message: &[u8]) -> Vec<u8> {
        key.sign(message).unwrap().as_bytes().to_vec()
    }

    /// A node with two registered mailboxes that the same key owns.
    struct Fixture {
        auth: SignedChallengeAuth,
        clock: Arc<ManualClock>,
        node_peer: PeerId,
        reader: PeerId,
        mailbox: MailboxId,
        sibling: MailboxId,
        owner_key: DeviceAuthKey,
    }

    impl Fixture {
        fn new() -> Self {
            let registry = Arc::new(MemoryMailboxRegistry::new());
            let owner_key = DeviceAuthKey::generate().unwrap();
            for mailbox in [MailboxId::new([7; 32]), MailboxId::new([8; 32])] {
                let registered = registry
                    .register(&mailbox, &owner_key.public_key().unwrap())
                    .unwrap();
                assert_eq!(registered, RegisterOutcome::Registered);
            }
            Self::with_registry(registry, owner_key)
        }

        fn with_registry(registry: Arc<dyn MailboxRegistry>, owner_key: DeviceAuthKey) -> Self {
            let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
            Self {
                auth: SignedChallengeAuth::new(registry, clock.clone(), LIMITS).unwrap(),
                clock,
                node_peer: PeerId::random(),
                reader: PeerId::random(),
                mailbox: MailboxId::new([7; 32]),
                sibling: MailboxId::new([8; 32]),
                owner_key,
            }
        }

        fn challenge(&self) -> ChallengeNonce {
            self.auth
                .issue_challenge(&self.mailbox, &self.reader)
                .unwrap()
        }

        /// What an honest reader signs for this node.
        fn message(&self, nonce: &ChallengeNonce) -> Vec<u8> {
            get_proof_message(&self.node_peer.to_bytes(), &self.mailbox, nonce).unwrap()
        }

        fn decide(
            &self,
            mailbox: &MailboxId,
            proof: &[u8],
            nonce: &ChallengeNonce,
        ) -> AuthDecision {
            let request = GetAuthRequest::new(mailbox, proof, nonce, &self.node_peer, &self.reader);
            self.auth.authorize_get(&request)
        }

        /// The honest flow: challenge, sign with the owner's key, get.
        fn honest_get(&self) -> AuthDecision {
            let nonce = self.challenge();
            let proof = sign(&self.owner_key, &self.message(&nonce));
            self.decide(&self.mailbox, &proof, &nonce)
        }
    }

    #[test]
    fn the_owner_signing_a_fresh_challenge_may_read() {
        assert_eq!(Fixture::new().honest_get(), AuthDecision::Allow);
    }

    #[test]
    fn a_signature_by_another_key_is_denied() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let stranger = DeviceAuthKey::generate().unwrap();
        let proof = sign(&stranger, &fx.message(&nonce));
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn a_reused_challenge_is_denied_even_with_a_valid_signature() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let proof = sign(&fx.owner_key, &fx.message(&nonce));
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Allow);
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn a_different_valid_signature_of_the_same_challenge_is_still_one_use() {
        // XEdDSA is randomized: two signatures of one message differ in bytes
        // and both verify. Replay protection must not depend on those bytes.
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let message = fx.message(&nonce);
        let first = sign(&fx.owner_key, &message);
        let second = sign(&fx.owner_key, &message);
        assert_ne!(first, second, "signatures are randomized");
        assert_eq!(fx.decide(&fx.mailbox, &first, &nonce), AuthDecision::Allow);
        assert_eq!(fx.decide(&fx.mailbox, &second, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn a_failed_attempt_spends_the_challenge() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let message = fx.message(&nonce);
        let wrong = sign(&DeviceAuthKey::generate().unwrap(), &message);
        assert_eq!(fx.decide(&fx.mailbox, &wrong, &nonce), AuthDecision::Deny);
        let right = sign(&fx.owner_key, &message);
        assert_eq!(fx.decide(&fx.mailbox, &right, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn an_expired_challenge_is_denied() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let proof = sign(&fx.owner_key, &fx.message(&nonce));
        fx.clock.advance(LIMITS.ttl);
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn a_challenge_issued_to_another_peer_is_denied_and_stays_usable_by_its_owner() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let proof = sign(&fx.owner_key, &fx.message(&nonce));
        let thief = PeerId::random();
        let stolen = GetAuthRequest::new(&fx.mailbox, &proof, &nonce, &fx.node_peer, &thief);
        // Even a perfect proof does not help the thief, and it does not spend
        // the owner's challenge.
        assert_eq!(fx.auth.authorize_get(&stolen), AuthDecision::Deny);
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Allow);
    }

    #[test]
    fn a_challenge_never_issued_is_denied() {
        let fx = Fixture::new();
        let invented = ChallengeNonce::new([0x42; 32]);
        let proof = sign(&fx.owner_key, &fx.message(&invented));
        assert_eq!(
            fx.decide(&fx.mailbox, &proof, &invented),
            AuthDecision::Deny
        );
    }

    #[test]
    fn a_challenge_for_one_mailbox_does_not_open_another_owned_by_the_same_key() {
        let fx = Fixture::new();
        // Issued for `mailbox`, answered with a signature that names `sibling`
        // (and the other way round): neither combination reads anything.
        let nonce = fx.challenge();
        let for_sibling = get_proof_message(&fx.node_peer.to_bytes(), &fx.sibling, &nonce).unwrap();
        let proof = sign(&fx.owner_key, &for_sibling);
        assert_eq!(fx.decide(&fx.sibling, &proof, &nonce), AuthDecision::Deny);

        let nonce = fx.challenge();
        let proof = sign(&fx.owner_key, &fx.message(&nonce));
        assert_eq!(fx.decide(&fx.sibling, &proof, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn a_proof_made_for_another_node_is_denied() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let elsewhere = PeerId::random();
        let message = get_proof_message(&elsewhere.to_bytes(), &fx.mailbox, &nonce).unwrap();
        let proof = sign(&fx.owner_key, &message);
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn a_signature_without_the_domain_prefix_is_denied() {
        let fx = Fixture::new();
        let nonce = fx.challenge();
        let message = fx.message(&nonce);
        let unprefixed = message.strip_prefix(GET_PROOF_DOMAIN).unwrap();
        let proof = sign(&fx.owner_key, unprefixed);
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Deny);
    }

    #[test]
    fn an_unknown_mailbox_is_denied_like_a_bad_proof_and_still_gets_a_challenge() {
        let fx = Fixture::new();
        let unknown = MailboxId::new([0x99; 32]);
        let nonce = fx.auth.issue_challenge(&unknown, &fx.reader).unwrap();
        let message = get_proof_message(&fx.node_peer.to_bytes(), &unknown, &nonce).unwrap();
        let proof = sign(&fx.owner_key, &message);
        assert_eq!(fx.decide(&unknown, &proof, &nonce), AuthDecision::Deny);
        // The challenge was spent even though the mailbox has no key.
        assert_eq!(fx.auth.challenges.open_challenges(), 0);
    }

    /// Counts how many times the port looked a key up.
    struct CountingRegistry {
        inner: MemoryMailboxRegistry,
        lookups: std::sync::atomic::AtomicUsize,
    }

    impl CountingRegistry {
        fn lookups(&self) -> usize {
            self.lookups.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl MailboxRegistry for CountingRegistry {
        fn register(
            &self,
            mailbox_id: &MailboxId,
            key: &DeviceAuthPublicKey,
        ) -> Result<RegisterOutcome, StoreError> {
            self.inner.register(mailbox_id, key)
        }

        fn register_within_quota(
            &self,
            mailbox_id: &MailboxId,
            key: &DeviceAuthPublicKey,
            max_mailboxes: u64,
        ) -> Result<RegisterOutcome, StoreError> {
            self.inner
                .register_within_quota(mailbox_id, key, max_mailboxes)
        }

        fn read_key(
            &self,
            mailbox_id: &MailboxId,
        ) -> Result<Option<DeviceAuthPublicKey>, StoreError> {
            self.lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.read_key(mailbox_id)
        }

        fn mailbox_count(&self) -> Result<u64, StoreError> {
            self.inner.mailbox_count()
        }
    }

    #[test]
    fn a_get_without_a_valid_challenge_costs_no_registry_lookup() {
        let owner_key = DeviceAuthKey::generate().unwrap();
        let registry = Arc::new(CountingRegistry {
            inner: MemoryMailboxRegistry::new(),
            lookups: 0.into(),
        });
        for mailbox in [MailboxId::new([7; 32]), MailboxId::new([8; 32])] {
            registry
                .register(&mailbox, &owner_key.public_key().unwrap())
                .unwrap();
        }
        let fx = Fixture::with_registry(registry.clone(), owner_key);

        // A good read looks the key up once, and spends its challenge.
        let nonce = fx.challenge();
        let proof = sign(&fx.owner_key, &fx.message(&nonce));
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Allow);
        assert_eq!(registry.lookups(), 1);

        // Spent, never issued, expired and issued-for-another-mailbox
        // challenges are denied before any lookup.
        assert_eq!(fx.decide(&fx.mailbox, &proof, &nonce), AuthDecision::Deny);
        let invented = ChallengeNonce::new([0x42; 32]);
        let invented_proof = sign(&fx.owner_key, &fx.message(&invented));
        assert_eq!(
            fx.decide(&fx.mailbox, &invented_proof, &invented),
            AuthDecision::Deny
        );
        let stale = fx.challenge();
        let stale_proof = sign(&fx.owner_key, &fx.message(&stale));
        fx.clock.advance(LIMITS.ttl);
        assert_eq!(
            fx.decide(&fx.mailbox, &stale_proof, &stale),
            AuthDecision::Deny
        );
        let for_mailbox = fx.challenge();
        let proof = sign(&fx.owner_key, &fx.message(&for_mailbox));
        assert_eq!(
            fx.decide(&fx.sibling, &proof, &for_mailbox),
            AuthDecision::Deny
        );
        assert_eq!(registry.lookups(), 1, "no lookup without a valid challenge");

        // Control: a valid challenge with a wrong signature does reach the registry.
        let nonce = fx.challenge();
        let wrong = sign(&DeviceAuthKey::generate().unwrap(), &fx.message(&nonce));
        assert_eq!(fx.decide(&fx.mailbox, &wrong, &nonce), AuthDecision::Deny);
        assert_eq!(registry.lookups(), 2);
    }

    #[test]
    fn a_time_to_live_that_overflows_the_clock_is_refused_at_startup() {
        let limits = ChallengeLimits {
            ttl: Duration::MAX,
            ..LIMITS
        };
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let error =
            SignedChallengeAuth::new(Arc::new(MemoryMailboxRegistry::new()), clock, limits).err();
        assert!(
            matches!(
                error,
                Some(AuthSetupError::Challenges(
                    ChallengeSetupError::TtlOverflowsClock { .. }
                ))
            ),
            "{error:?}"
        );
    }

    #[test]
    fn malformed_proofs_are_denied() {
        let fx = Fixture::new();
        let bad_lengths = [0_usize, 1, 63, 65, MAX_AUTH_PROOF_BYTES];
        for len in bad_lengths {
            let nonce = fx.challenge();
            assert_eq!(
                fx.decide(&fx.mailbox, &vec![0x5A; len], &nonce),
                AuthDecision::Deny,
                "length {len}"
            );
        }
        let nonce = fx.challenge();
        assert_eq!(
            fx.decide(&fx.mailbox, &[0; 64], &nonce),
            AuthDecision::Deny,
            "all zero signature"
        );
    }

    #[test]
    fn a_flipped_bit_anywhere_in_the_signature_is_denied() {
        let fx = Fixture::new();
        for bit in (0..64 * 8).step_by(37) {
            let nonce = fx.challenge();
            let mut proof = sign(&fx.owner_key, &fx.message(&nonce));
            proof[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                fx.decide(&fx.mailbox, &proof, &nonce),
                AuthDecision::Deny,
                "bit {bit}"
            );
        }
    }

    #[test]
    fn a_failing_registry_denies_the_get() {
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
        let owner_key = DeviceAuthKey::generate().unwrap();
        let fx = Fixture::with_registry(Arc::new(Broken), owner_key);
        assert_eq!(fx.honest_get(), AuthDecision::Deny);
    }

    #[test]
    fn each_honest_read_needs_its_own_challenge() {
        let fx = Fixture::new();
        assert_eq!(fx.honest_get(), AuthDecision::Allow);
        assert_eq!(fx.honest_get(), AuthDecision::Allow);
    }
}
