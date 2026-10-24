// SPDX-License-Identifier: AGPL-3.0-only
//! The read proof of an intro queue, `ReadIntro` (ADR 0021 section 2.7).
//!
//! The device reads its intro queue after a challenge with the purpose "intro
//! read" for the queue key, and proves it with an `XEdDSA` signature by its
//! **device authentication key**, the active holder of `device_id` in the
//! node's join of the `DeviceList`s (ADR 0014 section 2.4):
//!
//! ```text
//! pigeon.intro-read.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
//! ```
//!
//! The device key is the right key here because the queue is already named by
//! the account (ADR 0021 section 2.7), and it lets the node refuse a revoked
//! key. For linking, the key is the temporary bundle's device key. Which key is
//! the active holder, the purpose of the challenge and the single use of the
//! nonce are the node's checks; this module is the signature.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::INTRO_READ_DOMAIN;

use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN};
use crate::mailbox_proof::{MailboxProofError, node_bound_message};

const _: () = assert!(INTRO_READ_DOMAIN.len() == 20);
const _: () = assert!(ACCOUNT_ID_LEN == 32);

/// An intro read proof: the device authentication key's signature over a
/// node-bound intro read challenge. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntroReadProof(DeviceAuthSignature);

impl IntroReadProof {
    /// Signs the read of the intro queue of (`account_id`, `device_id`) at the
    /// node that issued `nonce`.
    ///
    /// `node_peer_id` must be the peer id that the authenticated connection to
    /// the node proved, never a value taken from a message. The signature is
    /// checked before the proof is returned.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::Internal`] if signing fails or the fresh signature
    /// does not verify.
    pub fn sign(
        device_key: &DeviceAuthKey,
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Self, MailboxProofError> {
        let device_public_key = device_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let signed = Self::signed_bytes(node_peer_id, account_id, device_id, nonce)?;
        let signature = device_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        let proof = Self(signature);
        proof
            .verify(
                &device_public_key,
                node_peer_id,
                account_id,
                device_id,
                nonce,
            )
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(proof)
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

    /// The node's check, with the device key it holds as the active holder of
    /// `device_id`, its own authenticated peer id and the nonce it issued for
    /// this connection. A scalar `s >= L` is refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::InvalidSignature`] for any signature that does not
    /// verify: another key, account, device, node or nonce included.
    pub fn verify(
        &self,
        device_public_key: &DeviceAuthPublicKey,
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(node_peer_id, account_id, device_id, nonce)?;
        device_public_key
            .verify(&signed, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the device key signs, rebuilt from the values the
    /// verifier holds.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn signed_bytes(
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> {
        node_bound_message(
            INTRO_READ_DOMAIN,
            node_peer_id,
            &[account_id.as_bytes(), &[device_id.get()], nonce.as_bytes()],
        )
    }

    /// The 64 signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        self.0.as_bytes()
    }
}

#[cfg(test)]
mod tests;
