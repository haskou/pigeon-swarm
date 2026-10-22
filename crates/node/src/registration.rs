// SPDX-License-Identifier: AGPL-3.0-only
//! What a `Register` asks of the node and what the node may answer (spec §4.5).
//!
//! A mailbox is registered with its own read key. Two things decide whether a
//! registration is accepted, and they are kept apart:
//!
//! - **Proof of possession** (the signature in the request), checked by the
//!   [`MailboxAuth`](crate::auth::MailboxAuth) implementation: nobody can
//!   register a key it cannot sign with.
//! - **Admission** ([`AdmissionPolicy`]): the node owner's choice to allow new
//!   identities through this node at all, and how many mailboxes it keeps.
//!   Over the limit the node says so and removes nothing.

use std::{fmt, num::NonZeroU64};

use libp2p::PeerId;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::{ErrorCode, MAILBOX_PUBLIC_KEY_BYTES, MailboxId},
};

/// Whether this node accepts mailboxes it has not seen before (spec §4.5:
/// "allow or not new identities through this node").
///
/// The default is [`AdmissionPolicy::Closed`]: a node whose owner did not opt
/// in registers nobody. Re-registering an existing mailbox is not possible
/// either while closed; operators can still add keys through the registry port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdmissionPolicy {
    /// No new mailboxes.
    #[default]
    Closed,
    /// New mailboxes are accepted until the node holds `max_mailboxes`.
    Open {
        /// Most mailboxes the node keeps (`--max-mailboxes`). It is greater
        /// than zero by construction.
        max_mailboxes: NonZeroU64,
    },
}

/// What the port is told about one `Register`.
///
/// `Debug` shows the truncated mailbox id and nonce, the peers and the proof
/// length, never the proof or key bytes.
#[non_exhaustive]
pub struct RegisterAuthRequest<'a> {
    /// The mailbox to register.
    pub mailbox_id: &'a MailboxId,
    /// The mailbox public key as the requester sent it; not yet checked for
    /// canonical form.
    pub public_key: &'a [u8; MAILBOX_PUBLIC_KEY_BYTES],
    /// The proof of possession carried by the request.
    pub proof: &'a [u8],
    /// The challenge nonce the proof answers.
    pub challenge_nonce: &'a ChallengeNonce,
    /// This node. The proof is checked against *this* peer id, so a proof made
    /// for another node never verifies here.
    pub local_peer: &'a PeerId,
    /// The authenticated peer that sent the request.
    pub remote_peer: &'a PeerId,
}

impl<'a> RegisterAuthRequest<'a> {
    /// Builds the request handed to
    /// [`MailboxAuth::register_mailbox`](crate::auth::MailboxAuth::register_mailbox).
    #[must_use]
    pub const fn new(
        mailbox_id: &'a MailboxId,
        public_key: &'a [u8; MAILBOX_PUBLIC_KEY_BYTES],
        proof: &'a [u8],
        challenge_nonce: &'a ChallengeNonce,
        local_peer: &'a PeerId,
        remote_peer: &'a PeerId,
    ) -> Self {
        Self {
            mailbox_id,
            public_key,
            proof,
            challenge_nonce,
            local_peer,
            remote_peer,
        }
    }
}

impl fmt::Debug for RegisterAuthRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterAuthRequest")
            .field("mailbox_id", self.mailbox_id)
            .field("proof_len", &self.proof.len())
            .field("challenge_nonce", self.challenge_nonce)
            .field("local_peer", self.local_peer)
            .field("remote_peer", self.remote_peer)
            .finish_non_exhaustive()
    }
}

/// The outcome of a `Register`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterDecision {
    /// The mailbox is new and now has the requested key.
    Registered,
    /// The mailbox already had exactly this key; nothing changed.
    AlreadyRegistered,
    /// The mailbox has another key; nothing changed.
    KeyConflict,
    /// The node holds as many mailboxes as allowed; nothing was registered and
    /// nothing was removed.
    QuotaExceeded,
    /// The node owner does not allow new mailboxes.
    Closed,
    /// The challenge or the proof of possession is not valid. One answer for
    /// every reason, so it tells a prober nothing.
    Denied,
    /// The registry failed; the cause is in the node log.
    Internal,
}

impl RegisterDecision {
    /// The error code of the response, or `None` when the registration holds
    /// (new or repeated, which look the same to the requester).
    #[must_use]
    pub const fn error_code(self) -> Option<ErrorCode> {
        match self {
            Self::Registered | Self::AlreadyRegistered => None,
            Self::KeyConflict => Some(ErrorCode::KeyConflict),
            Self::QuotaExceeded => Some(ErrorCode::QuotaExceeded),
            Self::Closed => Some(ErrorCode::RegistrationClosed),
            Self::Denied => Some(ErrorCode::Denied),
            Self::Internal => Some(ErrorCode::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_is_closed_unless_the_owner_opts_in() {
        assert_eq!(AdmissionPolicy::default(), AdmissionPolicy::Closed);
    }

    #[test]
    fn only_a_held_registration_has_no_error_code() {
        assert_eq!(RegisterDecision::Registered.error_code(), None);
        assert_eq!(RegisterDecision::AlreadyRegistered.error_code(), None);
        let failures = [
            (RegisterDecision::KeyConflict, ErrorCode::KeyConflict),
            (RegisterDecision::QuotaExceeded, ErrorCode::QuotaExceeded),
            (RegisterDecision::Closed, ErrorCode::RegistrationClosed),
            (RegisterDecision::Denied, ErrorCode::Denied),
            (RegisterDecision::Internal, ErrorCode::Internal),
        ];
        for (decision, code) in failures {
            assert_eq!(decision.error_code(), Some(code));
        }
    }

    #[test]
    fn debug_hides_the_proof_and_the_key_bytes() {
        let id = MailboxId::new([0xEF; 32]);
        let nonce = ChallengeNonce::new([0xCD; 32]);
        let (local, remote) = (PeerId::random(), PeerId::random());
        let key = [0x77; MAILBOX_PUBLIC_KEY_BYTES];
        let request =
            RegisterAuthRequest::new(&id, &key, b"TOPSECRETPROOF", &nonce, &local, &remote);
        let shown = format!("{request:?}");
        assert!(shown.contains("MailboxId(efefefef..)"), "{shown}");
        assert!(shown.contains("proof_len: 14"), "{shown}");
        assert!(!shown.contains("TOPSECRET"), "{shown}");
        assert!(!shown.contains("84, 79"), "{shown}");
        assert!(!shown.contains("119"), "{shown}");
    }
}
