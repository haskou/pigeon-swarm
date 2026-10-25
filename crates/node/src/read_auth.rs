// SPDX-License-Identifier: AGPL-3.0-only
//! [`MailboxAuth`] under the mailbox key: a `Get` of `/pigeon/mailbox/1` is
//! allowed only with a fresh one-time challenge signed by the mailbox key `MK`
//! of the stored registration (ADR 0021 section 2.4).
//!
//! The flow (spec §4.5, "reading needs signing a challenge"):
//!
//! 1. The reader asks for a challenge with the purpose "mailbox read" and the
//!    mailbox id as subject; the node issues a random nonce from its
//!    [`ChallengeBook`], for any id.
//! 2. The reader signs the read message of `pigeon-crypto`
//!    ([`MailboxReadProof`]: domain `pigeon.mailbox-read.v1`, this node's peer
//!    id, the mailbox id, the nonce) with `MK`.
//! 3. The node spends the nonce, reads the stored registration for the mailbox
//!    id, and verifies the proof under the `MK_public` the registration carries.
//!
//! Decisions that matter for security:
//!
//! - **Replay protection is the nonce.** A signature is never used as a key, a
//!   cache entry or a dedupe record: `XEdDSA` signatures are randomized, so two
//!   byte-different signatures can both prove the same challenge. The
//!   single-use nonce makes the second one useless anyway.
//! - **The nonce is spent first.** A wrong signature burns the challenge, so
//!   one challenge gives one verification attempt.
//! - **A challenge belongs to the peer it was issued to, for one purpose and
//!   one subject.** The book compares the issuing peer with `remote_peer`, the
//!   peer the transport authenticated. Another peer is denied and does not
//!   spend the challenge: a thief gains nothing and cannot burn the owner's
//!   attempt. A challenge of another purpose (an intro read) never opens a
//!   mailbox.
//! - **One answer for every failure.** Unknown mailbox, a mailbox that has
//!   only a tombstone, an expired, reused or foreign challenge, and a
//!   malformed or wrong signature all return [`AuthDecision::Deny`].
//! - **No work for a challenge that is not valid.** A `Get` whose challenge is
//!   unknown, spent, expired, for another mailbox or issued to another peer is
//!   denied at once, without a registry lookup or a verification: the sender
//!   chose that case, so the shortcut tells it nothing about the mailbox.
//! - **Unknown mailbox costs the same as a bad signature.** Once the challenge
//!   is valid, the signature is verified even when the mailbox has no
//!   registration, against a stand-in key, so the time taken does not tell the
//!   two cases apart.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::{
    clock::Clock,
    error::CryptoError,
    mailbox_key::{MailboxKey, MailboxPublicKey},
    mailbox_read_proof::MailboxReadProof,
};
use pigeon_proto::{challenge::ChallengeNonce, mailbox::MailboxId, mailbox_v1::ChallengePurpose};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    challenge::ChallengeBook,
    registry::MailboxRegistry,
};

/// The stand-in key could not be made.
#[derive(Debug, thiserror::Error)]
#[error("cannot generate the stand-in mailbox key: {0}")]
pub struct ReadAuthSetupError(#[from] CryptoError);

/// Challenge-and-signature implementation of the [`MailboxAuth`] port for
/// `/pigeon/mailbox/1`.
pub struct MailboxReadAuth {
    registry: Arc<dyn MailboxRegistry>,
    challenges: Arc<ChallengeBook>,
    /// Verified against when the mailbox has no registration, so that case
    /// costs the same as a wrong signature. Its private half was dropped at
    /// creation, so nothing can ever sign for it.
    stand_in_key: MailboxPublicKey,
}

impl MailboxReadAuth {
    /// Builds the port over `registry`, issuing and spending nonces of
    /// `challenges` (shared with the other users of the book, such as the intro
    /// service). `clock` only supplies the process start time of the hedged key
    /// derivation of the stand-in key.
    ///
    /// # Errors
    /// [`ReadAuthSetupError`] when the stand-in key cannot be made.
    pub fn new(
        registry: Arc<dyn MailboxRegistry>,
        challenges: Arc<ChallengeBook>,
        clock: &dyn Clock,
    ) -> Result<Self, ReadAuthSetupError> {
        Ok(Self {
            registry,
            challenges,
            stand_in_key: MailboxKey::generate(None, clock)?.public_key()?,
        })
    }

    /// The `MK_public` of the stored registration. A failing registry reads as
    /// "no registration" (the `Get` is denied); the failure is logged for the
    /// operator.
    fn registered_key(&self, mailbox_id: &MailboxId) -> Option<MailboxPublicKey> {
        match self.registry.registration(mailbox_id) {
            Ok(registration) => registration.map(|held| *held.mailbox_public_key()),
            Err(err) => {
                tracing::error!(%err, "mailbox registry lookup failed; denying the get");
                None
            }
        }
    }
}

/// Checks `proof` as the read proof under `key` for the node `node_peer`.
fn proof_verifies(
    key: &MailboxPublicKey,
    proof: &[u8],
    node_peer: &PeerId,
    nonce: &ChallengeNonce,
) -> bool {
    MailboxReadProof::from_bytes(proof)
        .and_then(|proof| proof.verify(key, &node_peer.to_bytes(), nonce))
        .is_ok()
}

impl MailboxAuth for MailboxReadAuth {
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
        let proof_is_valid = proof_verifies(
            registered_key.as_ref().unwrap_or(&self.stand_in_key),
            request.auth_proof,
            request.local_peer,
            request.challenge_nonce,
        );
        if registered_key.is_some() && proof_is_valid {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny
        }
    }
}

#[cfg(test)]
mod tests;
