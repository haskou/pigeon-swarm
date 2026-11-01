// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of a `ConfirmLinkingIntro` (ADR 0025 §2.6.8, and §2.8.3 "The
//! confirm"): the new device deletes named blobs of its temporary intro queue
//! at one node.
//!
//! The temporary device authentication key signs, with `XEdDSA`, the bytes
//! `pigeon_proto::mailbox_v1::linking_confirm_signed_bytes` builds:
//!
//! ```text
//! pigeon.linking-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
//! ```
//!
//! The layout and its canonical form belong to `pigeon-proto` (the known
//! answer of the bytes is tested there); the node rebuilds the same bytes and
//! verifies with the device key of the verified bundle it stored
//! (`DeviceAuthPublicKey::verify`), so this module is only the signer. The
//! queue key is not a caller's value: the temporary identity derives the key
//! of its own queue, (temporary account, device 1), so this key can confirm no
//! other queue. The domain differs from `pigeon.linking-close.v1` and
//! `pigeon.intro-read.v1` at bytes 16 and 7 (from 0), so neither is a confirm.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::{
    ConfirmStatementError, IntroBlobNames, IntroQueueKey, LINKING_CONFIRM_DOMAIN,
    linking_confirm_signed_bytes,
};

use super::temporary_device_key::TemporaryDeviceAuthKey;
use crate::device_auth::{DeviceAuthSignature, SIGNATURE_LEN};
use crate::mailbox_proof::MailboxProofError;

const _: () = assert!(LINKING_CONFIRM_DOMAIN.len() == 25);

/// A confirm proof: the temporary device key's signature over the confirm
/// bytes of one node, queue, challenge nonce and list of names. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkingConfirmProof(DeviceAuthSignature);

impl LinkingConfirmProof {
    /// Signs the confirm of `names` of `queue` at the node `node_peer_id`
    /// that issued `nonce`. The fresh signature is checked before it is
    /// returned.
    pub(super) fn sign(
        device_key: &TemporaryDeviceAuthKey,
        node_peer_id: &[u8],
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
    ) -> Result<Self, MailboxProofError> {
        let device_public = device_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let signed = linking_confirm_signed_bytes(node_peer_id, queue, nonce, names)
            .map_err(statement_error)?;
        let signature = device_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        device_public
            .verify(&signed, &signature)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(Self(signature))
    }

    /// The 64 signature bytes, the `proof` field of the request.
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
