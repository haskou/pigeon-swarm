// SPDX-License-Identifier: AGPL-3.0-only
//! The `MailboxAuth` port: who may read a mailbox.
//!
//! The node never interprets `auth_proof`; it calls the port on every `Get`
//! (spec §4.5: reading needs a signature over a challenge, by the mailbox's
//! registered key). The port also issues the challenge, because only the
//! implementation knows how it will check the answer.
//! [`crate::challenge_auth::SignedChallengeAuth`] is the implementation over
//! `pigeon-crypto` (PS-082); [`DenyAll`] rejects every `Get`.

use std::fmt;

use libp2p::PeerId;
use pigeon_proto::{challenge::ChallengeNonce, mailbox::MailboxId};

use crate::registration::{RegisterAuthRequest, RegisterDecision};

/// What the port is told about one `Get`.
///
/// `Debug` shows the truncated mailbox id and nonce, the peers and the proof
/// length, never the proof bytes.
#[non_exhaustive]
pub struct GetAuthRequest<'a> {
    /// The mailbox being read.
    pub mailbox_id: &'a MailboxId,
    /// The proof carried by the request, at most `MAX_AUTH_PROOF_BYTES`.
    pub auth_proof: &'a [u8],
    /// The challenge nonce the proof answers.
    pub challenge_nonce: &'a ChallengeNonce,
    /// This node, so a proof can be bound to the node that checks it.
    pub local_peer: &'a PeerId,
    /// The authenticated peer that sent the request.
    pub remote_peer: &'a PeerId,
}

impl fmt::Debug for GetAuthRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetAuthRequest")
            .field("mailbox_id", self.mailbox_id)
            .field("auth_proof_len", &self.auth_proof.len())
            .field("challenge_nonce", self.challenge_nonce)
            .field("local_peer", self.local_peer)
            .field("remote_peer", self.remote_peer)
            .finish()
    }
}

impl<'a> GetAuthRequest<'a> {
    /// Builds the request handed to [`MailboxAuth::authorize_get`].
    #[must_use]
    pub const fn new(
        mailbox_id: &'a MailboxId,
        auth_proof: &'a [u8],
        challenge_nonce: &'a ChallengeNonce,
        local_peer: &'a PeerId,
        remote_peer: &'a PeerId,
    ) -> Self {
        Self {
            mailbox_id,
            auth_proof,
            challenge_nonce,
            local_peer,
            remote_peer,
        }
    }
}

/// The decision of the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    /// The proof is valid for the mailbox.
    Allow,
    /// Anything else: bad proof, unknown mailbox, internal failure.
    Deny,
}

/// Port: issues challenges and verifies the authorization proof of a `Get`.
///
/// Implementations must be fast and must not block on the network. Unknown
/// mailbox and invalid proof must both be [`AuthDecision::Deny`], and
/// [`MailboxAuth::issue_challenge`] must not depend on whether the mailbox
/// exists, so the node does not reveal which mailboxes exist.
pub trait MailboxAuth: Send + Sync {
    /// Issues the one-time nonce that `requester` must have signed before it
    /// can read `mailbox_id`. `None` means no challenge is issued; the node
    /// answers `Denied`.
    fn issue_challenge(&self, mailbox_id: &MailboxId, requester: &PeerId)
    -> Option<ChallengeNonce>;

    /// Decides whether the `Get` may proceed.
    fn authorize_get(&self, request: &GetAuthRequest<'_>) -> AuthDecision;

    /// Registers a mailbox if the proof of possession holds and the node's
    /// admission policy allows it (see [`crate::registration`]).
    ///
    /// The default refuses every registration, so an implementation that does
    /// not mention registration cannot admit anyone by accident.
    fn register_mailbox(&self, _request: &RegisterAuthRequest<'_>) -> RegisterDecision {
        RegisterDecision::Denied
    }
}

/// Default implementation: rejects every `Get`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAll;

impl MailboxAuth for DenyAll {
    fn issue_challenge(
        &self,
        _mailbox_id: &MailboxId,
        _requester: &PeerId,
    ) -> Option<ChallengeNonce> {
        None
    }

    fn authorize_get(&self, _request: &GetAuthRequest<'_>) -> AuthDecision {
        AuthDecision::Deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_all_denies_everything() {
        let id = MailboxId::new([1; 32]);
        let nonce = ChallengeNonce::new([2; 32]);
        let local = PeerId::random();
        let remote = PeerId::random();
        for proof in [&[][..], &[0; 64][..], &[0xFF; 1024][..]] {
            let request = GetAuthRequest::new(&id, proof, &nonce, &local, &remote);
            assert_eq!(DenyAll.authorize_get(&request), AuthDecision::Deny);
        }
    }

    #[test]
    fn deny_all_registers_nobody() {
        let id = MailboxId::new([1; 32]);
        let nonce = ChallengeNonce::new([2; 32]);
        let (local, remote) = (PeerId::random(), PeerId::random());
        let key = [5; 33];
        let request = RegisterAuthRequest::new(&id, &key, &[0; 64], &nonce, &local, &remote);
        assert_eq!(DenyAll.register_mailbox(&request), RegisterDecision::Denied);
    }

    #[test]
    fn deny_all_issues_no_challenge() {
        assert_eq!(
            DenyAll.issue_challenge(&MailboxId::new([1; 32]), &PeerId::random()),
            None
        );
    }

    #[test]
    fn get_auth_request_debug_hides_the_proof_bytes() {
        let id = MailboxId::new([0xEF; 32]);
        let local = PeerId::random();
        let remote = PeerId::random();
        let nonce = ChallengeNonce::new([0xCD; 32]);
        let request = GetAuthRequest::new(&id, b"TOPSECRETPROOF", &nonce, &local, &remote);
        let shown = format!("{request:?}");
        assert!(shown.contains("MailboxId(efefefef..)"), "{shown}");
        assert!(shown.contains("auth_proof_len: 14"), "{shown}");
        assert!(shown.contains("ChallengeNonce(cdcdcdcd..)"), "{shown}");
        assert!(!shown.contains("TOPSECRET"), "{shown}");
        assert!(!shown.contains("84, 79"), "{shown}");
    }
}
