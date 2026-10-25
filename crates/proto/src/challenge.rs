// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time challenge nonce of `/pigeon/mailbox/0` (spec §4.5: "reading
//! requires signing a challenge") and the retired signing domains of that
//! protocol.
//!
//! The node issues a [`ChallengeNonce`] on request. `/pigeon/mailbox/0` is
//! denied by every node since PS-527 and no client signs for it any more: the
//! message builders of the two device-key proofs (`Get` and `Register`) are gone
//! (PS-501), and `/pigeon/mailbox/1` builds its proofs in `pigeon-crypto` with
//! the mailbox key (ADR 0021 §2.3 and §2.4). [`ChallengeNonce`] is shared with
//! `/1` ([`crate::mailbox_v1`]).
//!
//! This module depends only on the shared identifier, error and limit modules,
//! never on [`crate::mailbox`], which builds its `Get` and `Challenge` messages
//! from the types here.

use std::fmt;

pub use crate::limits::{CHALLENGE_NONCE_BYTES, MAILBOX_PUBLIC_KEY_BYTES, MAX_NODE_PEER_ID_BYTES};
use crate::{error::ProtoError, mailbox_id::MailboxId};

/// **Retired** (ADR 0021 §2.10, ADR 0001 \[A21\]): the signing domain of the
/// device-key `Get` proof of `/pigeon/mailbox/0`. Nothing signs it any more
/// (PS-501 removed the message builder); the string stays registered because
/// old signatures exist, so no other use takes it.
pub const GET_PROOF_DOMAIN: &[u8] = b"pigeon.mailbox-get.v1";

/// **Retired** (ADR 0021 §2.10, ADR 0001 \[A21\]): the signing domain of the
/// device-key `Register` proof of possession of `/pigeon/mailbox/0`. Never
/// signed again; kept registered like [`GET_PROOF_DOMAIN`].
pub const REGISTER_PROOF_DOMAIN: &[u8] = b"pigeon.mailbox-register.v1";

/// A one-time nonce issued by a node for one mailbox.
///
/// Not secret (an attacker who sees it still needs the mailbox key), but the
/// `Debug` form shows only the first four bytes, like [`MailboxId`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChallengeNonce([u8; CHALLENGE_NONCE_BYTES]);

impl ChallengeNonce {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; CHALLENGE_NONCE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Checks the length of a slice from the wire.
    ///
    /// # Errors
    /// [`ProtoError::InvalidChallengeNonce`] unless `bytes` is exactly 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtoError> {
        <[u8; CHALLENGE_NONCE_BYTES]>::try_from(bytes)
            .map(Self)
            .map_err(|_| ProtoError::InvalidChallengeNonce(bytes.len()))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CHALLENGE_NONCE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for ChallengeNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ChallengeNonce({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Ask a node for a challenge to read a mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeRequest {
    /// The mailbox the reader wants to read.
    pub mailbox_id: MailboxId,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_retired_domains_are_ascii_and_unrelated_to_each_other() {
        assert_eq!(GET_PROOF_DOMAIN.len(), 21);
        assert_eq!(REGISTER_PROOF_DOMAIN.len(), 26);
        for domain in [GET_PROOF_DOMAIN, REGISTER_PROOF_DOMAIN] {
            assert!(domain.iter().all(|byte| (0x20..0x7f).contains(byte)));
        }
        assert!(!REGISTER_PROOF_DOMAIN.starts_with(GET_PROOF_DOMAIN));
        assert!(!GET_PROOF_DOMAIN.starts_with(REGISTER_PROOF_DOMAIN));
    }

    #[test]
    fn a_nonce_must_be_exactly_32_bytes() {
        for len in [0_usize, 1, 31, 33, 64] {
            assert_eq!(
                ChallengeNonce::from_slice(&vec![1; len]),
                Err(ProtoError::InvalidChallengeNonce(len))
            );
        }
        assert_eq!(
            ChallengeNonce::from_slice(&[7; 32]),
            Ok(ChallengeNonce::new([7; 32]))
        );
    }

    #[test]
    fn nonce_debug_is_truncated() {
        let shown = format!("{:?}", ChallengeNonce::new([0xAB; CHALLENGE_NONCE_BYTES]));
        assert_eq!(shown, "ChallengeNonce(abababab..)");
    }
}
