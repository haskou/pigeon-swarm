// SPDX-License-Identifier: AGPL-3.0-only
//! [`MailboxAuth`] under the mailbox key: a `Get` of `/pigeon/mailbox/1` is allowed
//! only with a fresh one-time challenge signed by the mailbox key `MK` of the stored
//! registration (ADR 0021 section 2.4, spec §4.5). The reader asks for a challenge
//! (any id gets one from the [`ChallengeBook`]), signs the [`MailboxReadProof`] with
//! `MK`, and the node spends the nonce, reads the registration and verifies.
//!
//! - **The nonce is spent first and is the replay protection**: a signature is never
//!   a key or a dedupe record (`XEdDSA` signatures are randomized).
//! - **A challenge belongs to the peer, purpose and subject** it was issued for;
//!   another peer is denied without spending it.
//! - **One answer for every failure** ([`AuthDecision::Deny`]). A challenge that is
//!   not valid is denied at once, with no lookup or verification: the sender chose
//!   that case, so the shortcut tells it nothing about the mailbox. A valid one
//!   against an unknown mailbox is verified against a stand-in key, so time tells
//!   the cases apart no better than the answer does.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::{
    error::CryptoError, mailbox_key::MailboxPublicKey, mailbox_read_proof::MailboxReadProof,
};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::{
    challenge::ChallengeNonce, mailbox_id::MailboxId, mailbox_v1::ChallengePurpose,
};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    challenge::ChallengeBook,
    registry::MailboxRegistry,
};

/// The stand-in key could not be made.
#[derive(Debug, thiserror::Error)]
#[error("cannot generate the stand-in mailbox key")]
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
    /// service). The stand-in key is a public key whose private half was
    /// dropped inside `pigeon-crypto` (`MailboxPublicKey::stand_in`).
    ///
    /// # Errors
    /// [`ReadAuthSetupError`] when the stand-in key cannot be made.
    pub fn new(
        registry: Arc<dyn MailboxRegistry>,
        challenges: Arc<ChallengeBook>,
    ) -> Result<Self, ReadAuthSetupError> {
        Ok(Self {
            registry,
            challenges,
            stand_in_key: MailboxPublicKey::stand_in()?,
        })
    }

    /// The `MK_public` of the stored registration. A failing registry reads as
    /// "no registration" (the `Get` is denied); the failure is logged for the
    /// operator.
    fn registered_key(&self, mailbox_id: &MailboxId) -> Option<MailboxPublicKey> {
        match self.registry.registration(mailbox_id) {
            Ok(registration) => registration.map(|held| *held.mailbox_public_key()),
            Err(err) => {
                tracing::error!(error = %chain_text(&err), "mailbox registry lookup failed; denying the get");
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

#[cfg(test)]
mod error_text_tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn a_failed_stand_in_key_names_itself_and_leaves_its_cause_to_the_source() {
        let cause = CryptoError::InvalidSignature;
        let error = ReadAuthSetupError::from(cause);
        assert_eq!(
            error.to_string(),
            "cannot generate the stand-in mailbox key"
        );
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause.to_string())
        );
    }
}
