// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time challenge nonce shared with `/pigeon/mailbox/1` (spec §4.5:
//! "reading requires signing a challenge") and the retired signing domains of
//! `/pigeon/mailbox/0`.
//!
//! The node issues a [`ChallengeNonce`] on request. `/pigeon/mailbox/0` is
//! retired and removed (ADR 0021 §2.12): no client signs for it and no node
//! serves it. Its two device-key proofs (`Get` and `Register`) have no message
//! builder any more, and `/pigeon/mailbox/1` builds its proofs in
//! `pigeon-crypto` with the mailbox key (ADR 0021 §2.3 and §2.4). The two
//! signing domains stay registered (ADR 0001 \[A21\]) because old signatures
//! exist. [`ChallengeNonce`] is used by `/1` ([`crate::mailbox_v1`]).
//!
//! This module depends only on the shared identifier, error and limit modules.

use std::fmt;

use crate::error::ProtoError;
pub use crate::limits::{
    CHALLENGE_NONCE_BYTES, MAILBOX_PUBLIC_KEY_BYTES, MAX_NODE_PEER_ID_BYTES,
    node_peer_id_length_prefix,
};
use crate::signing_domain::{DeviceAuth, SigningDomain};

/// **Retired** (ADR 0021 §2.10, ADR 0001 \[A21\]): the signing domain of the
/// device-key `Get` proof of the retired `/pigeon/mailbox/0`. Nothing signs it
/// any more, the message builder being gone; the string stays registered because
/// old signatures exist, so no other use takes it.
pub const GET_PROOF_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.mailbox-get.v1");

/// **Retired** (ADR 0021 §2.10, ADR 0001 \[A21\]): the signing domain of the
/// device-key `Register` proof of possession of the retired
/// `/pigeon/mailbox/0`. Never signed again; kept registered like
/// [`GET_PROOF_DOMAIN`].
pub const REGISTER_PROOF_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.mailbox-register.v1");

/// A one-time nonce issued by a node for one mailbox.
///
/// Not secret (an attacker who sees it still needs the mailbox key), but the
/// `Debug` form shows only the first four bytes, like [`crate::mailbox_id::MailboxId`].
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_retired_domains_are_ascii_and_unrelated_to_each_other() {
        assert_eq!(GET_PROOF_DOMAIN.as_bytes().len(), 21);
        assert_eq!(REGISTER_PROOF_DOMAIN.as_bytes().len(), 26);
        for domain in [GET_PROOF_DOMAIN, REGISTER_PROOF_DOMAIN] {
            assert!(
                domain
                    .as_bytes()
                    .iter()
                    .all(|byte| (0x20..0x7f).contains(byte))
            );
        }
        let (get, register) = (
            GET_PROOF_DOMAIN.as_bytes(),
            REGISTER_PROOF_DOMAIN.as_bytes(),
        );
        assert!(!register.starts_with(get));
        assert!(!get.starts_with(register));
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
