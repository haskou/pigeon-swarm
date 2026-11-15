// SPDX-License-Identifier: AGPL-3.0-only
//! The proof that withdraws a linking invitation, `CloseLinking` (ADR 0025
//! §2.6.5).
//!
//! The new device proves possession of the temporary device authentication key
//! with an `XEdDSA` signature over a node-bound message:
//!
//! ```text
//! pigeon.linking-close.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || nonce (32)
//! ```
//!
//! `node_peer_id` is the peer id the authenticated connection proved, never a
//! value from a message; `nonce` is the nonce of a `LINKING_CLOSE` challenge
//! the node issued to this peer. Which challenge entry is live, its subject
//! (the intro queue key of the temporary account) and its single use are the
//! node's checks; this module is the signature. The domain differs from
//! `pigeon.intro-read.v1` at byte 7, so a read proof is never a close proof.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::LINKING_CLOSE_DOMAIN;

use super::temporary_device_key::TemporaryDeviceAuthKey;
use super::temporary_id::{LINKING_TEMPORARY_ID_LEN, LinkingTemporaryId};
use super::verified::VerifiedLinkingBundle;
use crate::device_auth::{DeviceAuthSignature, SIGNATURE_LEN};
use crate::mailbox_proof::{MailboxProofError, node_bound_message};

const _: () = assert!(LINKING_CLOSE_DOMAIN.len() == 23);
const _: () = assert!(LINKING_TEMPORARY_ID_LEN == 32);

/// A close proof: the temporary device key's signature over a node-bound
/// `LINKING_CLOSE` challenge. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkingCloseProof(DeviceAuthSignature);

impl LinkingCloseProof {
    /// Signs the close of the invitation of `temporary_id` at the node that
    /// issued `nonce`. The fresh signature is checked before it is returned.
    pub(super) fn sign(
        device_key: &TemporaryDeviceAuthKey,
        temporary_id: &LinkingTemporaryId,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<Self, MailboxProofError> {
        let device_public = device_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let signed = signed_bytes(node_peer_id, temporary_id, nonce)?;
        let signature = device_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        device_public
            .verify(&signed, &signature)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(Self(signature))
    }

    /// Reads a proof received from outside.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::InvalidSignature`] unless the input is exactly 64
    /// bytes. The signature itself is checked by [`Self::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MailboxProofError> {
        DeviceAuthSignature::from_bytes(bytes)
            .map(Self)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The node's check: the proof verifies under the device key of the
    /// verified bundle it stored for this account, over its own authenticated
    /// peer id and the nonce it issued to this connection. A scalar `s >= L`
    /// is refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::InvalidSignature`] for any signature that does not
    /// verify: another key, account, node or nonce included.
    pub fn verify(
        &self,
        bundle: &VerifiedLinkingBundle,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<(), MailboxProofError> {
        let signed = signed_bytes(node_peer_id, bundle.temporary_id(), nonce)?;
        bundle
            .device_auth_public_key()
            .verify(&signed, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The 64 signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        self.0.as_bytes()
    }
}

/// The bytes the device key signs, rebuilt from the values the verifier holds.
fn signed_bytes(
    node_peer_id: &[u8],
    temporary_id: &LinkingTemporaryId,
    nonce: &ChallengeNonce,
) -> Result<Vec<u8>, MailboxProofError> {
    node_bound_message(
        LINKING_CLOSE_DOMAIN,
        node_peer_id,
        &[temporary_id.as_bytes(), nonce.as_bytes()],
    )
}
