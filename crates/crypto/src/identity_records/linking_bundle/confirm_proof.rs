// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of a `ConfirmLinkingIntro` (ADR 0025 section 2.6.8, and section
//! 2.8.3 "The confirm"): the new device deletes named blobs of its temporary
//! intro queue at one node. The temporary device key signs with `XEdDSA` the
//! domain `pigeon.linking-confirm.v1` and the fields of
//! `pigeon_proto::mailbox_v1::node_bound_confirm_fields`.
//!
//! The layout and its canonical form are `pigeon-proto`'s; the node rebuilds
//! the bytes and verifies with the device key of the bundle it stored, so this
//! module is only the signer. The queue key is derived by the temporary
//! identity for its own queue, so it confirms no other queue. The domain
//! differs from `pigeon.linking-close.v1` and `pigeon.intro-read.v1` at bytes
//! 16 and 7. Notes: ADR 0025 section 2.8.8, `linking_bundle/confirm_proof.rs`.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::{
    ConfirmStatementError, IntroBlobNames, IntroQueueKey, LINKING_CONFIRM_DOMAIN,
    node_bound_confirm_fields,
};

use super::temporary_device_key::TemporaryDeviceAuthKey;
use crate::device_auth::{DeviceAuthSignature, SIGNATURE_LEN};
use crate::mailbox_proof::MailboxProofError;

const _: () = assert!(LINKING_CONFIRM_DOMAIN.as_bytes().len() == 25);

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
        let signed = node_bound_confirm_fields(node_peer_id, queue, nonce, names)
            .map_err(statement_error)?;
        let signature = device_key
            .sign(LINKING_CONFIRM_DOMAIN, &signed)
            .map_err(|_| MailboxProofError::Internal)?;
        device_public
            .verify(LINKING_CONFIRM_DOMAIN, &signed, &signature)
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
