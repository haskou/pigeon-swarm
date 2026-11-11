// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of a `ConfirmIntro` (ADR 0021 section 2.7): a device confirms
//! blobs of its own intro queue that it has processed, at one node.
//!
//! The **device authentication key**, the active holder of `device_id` in the
//! node's join of the `DeviceList`s, signs with `XEdDSA` the bytes
//! `pigeon_proto::mailbox_v1::intro_confirm_signed_bytes` builds:
//!
//! ```text
//! pigeon.intro-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
//! ```
//!
//! The layout is the one of the linking confirm (`LinkingConfirmProof`,
//! ADR 0025 section 2.8.3) after the domain, so the domain is the only separator; the two differ at byte 7
//! (from 0), and the intro confirm differs from `pigeon.intro-read.v1` at
//! byte 13. The queue key is not a caller's value: it is derived here from
//! the account and the device ([`crate::intro_queue_key`]), on the signer's
//! side and the verifier's, so this proof confirms no other queue. The
//! nonce is the one of an `INTRO_READ` challenge of this node. Which key is
//! the active holder, the purpose and single use of the nonce, and the
//! deletion are the node's checks (ADR 0021 section 2.11); this module is
//! the signature.
//! The temporary queue of a linking device is confirmed by
//! `ConfirmLinkingIntro`, so there is no variant for the temporary key here.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::{
    ConfirmStatementError, INTRO_CONFIRM_DOMAIN, IntroBlobNames, intro_confirm_signed_bytes,
};

use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN};
use crate::intro_queue_key::intro_queue_key;
use crate::mailbox_proof::MailboxProofError;

const _: () = assert!(INTRO_CONFIRM_DOMAIN.len() == 23);

/// An intro confirm proof: the device authentication key's signature over the
/// confirm of a list of blob names of its intro queue at one node. Public
/// data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntroConfirmProof(DeviceAuthSignature);

impl IntroConfirmProof {
    /// Signs the confirm of `names` of the intro queue of (`account_id`,
    /// `device_id`) at the node that issued `nonce`.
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
        names: &IntroBlobNames,
    ) -> Result<Self, MailboxProofError> {
        let device_public_key = device_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let signed = Self::signed_bytes(node_peer_id, account_id, device_id, nonce, names)?;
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
                names,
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
    /// `device_id`, its own authenticated peer id, the nonce it issued for
    /// this connection and the names of the request. A scalar `s >= L` is
    /// refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::InvalidSignature`] for any signature that does not
    /// verify: another key, account, device, node, nonce or list included.
    pub fn verify(
        &self,
        device_public_key: &DeviceAuthPublicKey,
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(node_peer_id, account_id, device_id, nonce, names)?;
        device_public_key
            .verify(&signed, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the device key signs, rebuilt from the values the
    /// verifier holds; the queue key is derived from `account_id` and
    /// `device_id`.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn signed_bytes(
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
    ) -> Result<Vec<u8>, MailboxProofError> {
        let queue = intro_queue_key(account_id.as_bytes(), device_id.get());
        intro_confirm_signed_bytes(node_peer_id, &queue, nonce, names).map_err(statement_error)
    }

    /// The 64 signature bytes, the `auth_proof` field of the request.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        self.0.as_bytes()
    }
}

/// The proof error of a statement that could not be built. Exhaustive on
/// purpose: a new statement error must be mapped here, not swallowed.
const fn statement_error(error: ConfirmStatementError) -> MailboxProofError {
    match error {
        ConfirmStatementError::NodePeerId => MailboxProofError::NodePeerId,
    }
}

#[cfg(test)]
mod tests;
