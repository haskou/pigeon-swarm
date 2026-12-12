// SPDX-License-Identifier: AGPL-3.0-only
//! The subscribe of `/pigeon/intro-notify/1` (ADR 0036 rule 3): exactly 97
//! bytes, `account_id` (32), `device_id` (1), then the device authentication
//! key's `XEdDSA` signature (64) over
//!
//! ```text
//! pigeon.intro-notify.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
//! ```
//!
//! The layout of the intro read proof under its own domain. The account is
//! kept as the 32 received bytes, as in the intro read: a temporary linking
//! account has no typed `AccountId`, and every 32-byte string is a possible
//! account id (ADR 0001 section 2.9). The device id is 1 to 127, as in the
//! intro read (ADR 0021 section 2.5.3). The node takes the key from its own
//! record of the queue, or the stand-in key, so both paths do the same work;
//! the nonce, the order of the checks and the caps are the node's.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::INTRO_NOTIFY_DOMAIN;

use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN};
use crate::mailbox_proof::{MailboxProofError, node_bound_message};

/// The fixed length of an intro subscribe: the account id, the device id and
/// the signature (ADR 0036 rule 3). The protocol id fixes it, so the node reads
/// exactly this many bytes.
pub const INTRO_NOTIFY_SUBSCRIBE_LEN: usize = ACCOUNT_ID_LEN + 1 + SIGNATURE_LEN;

const _: () = assert!(INTRO_NOTIFY_SUBSCRIBE_LEN == 97);
const _: () = assert!(INTRO_NOTIFY_DOMAIN.len() == 22);

/// An intro subscribe: the queue it names by account and device, and the
/// device key's signature over a node-bound notify nonce. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntroNotifySubscribe {
    account_id: [u8; ACCOUNT_ID_LEN],
    device_id: DeviceId,
    proof: DeviceAuthSignature,
}

impl IntroNotifySubscribe {
    /// Signs the subscribe to the intro queue of (`account_id`, `device_id`)
    /// at the node that drew `nonce` for this stream.
    ///
    /// `node_peer_id` must be the peer id that the authenticated connection to
    /// the node proved. The subscribe is verified before it is returned.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::Internal`] if signing fails or the fresh subscribe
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
        let account_id = *account_id.as_bytes();
        let signed = Self::signed_bytes(node_peer_id, &account_id, device_id, nonce)?;
        let proof = device_key
            .sign(&signed)
            .map_err(|_| MailboxProofError::Internal)?;
        let subscribe = Self {
            account_id,
            device_id,
            proof,
        };
        subscribe
            .verify(&device_public_key, node_peer_id, nonce)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(subscribe)
    }

    /// Reads a subscribe received from a stream; the signature is checked by
    /// [`Self::verify`].
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::SubscribeLayout`] unless `bytes` is exactly
    /// [`INTRO_NOTIFY_SUBSCRIBE_LEN`] bytes with a device id of 1 to 127.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MailboxProofError> {
        let bytes: &[u8; INTRO_NOTIFY_SUBSCRIBE_LEN] = bytes
            .try_into()
            .map_err(|_| MailboxProofError::SubscribeLayout)?;
        let (account_id, rest) = bytes
            .split_first_chunk::<ACCOUNT_ID_LEN>()
            .ok_or(MailboxProofError::SubscribeLayout)?;
        let (device_id, proof) = rest
            .split_first()
            .ok_or(MailboxProofError::SubscribeLayout)?;
        Ok(Self {
            account_id: *account_id,
            device_id: DeviceId::new(*device_id).map_err(|_| MailboxProofError::SubscribeLayout)?,
            proof: DeviceAuthSignature::from_bytes(proof)
                .map_err(|_| MailboxProofError::SubscribeLayout)?,
        })
    }

    /// The 97 bytes the client writes: the account id, the device id, then the
    /// signature.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; INTRO_NOTIFY_SUBSCRIBE_LEN] {
        let mut bytes = [0; INTRO_NOTIFY_SUBSCRIBE_LEN];
        let (account_id, rest) = bytes.split_at_mut(ACCOUNT_ID_LEN);
        let (device_id, proof) = rest.split_at_mut(1);
        account_id.copy_from_slice(&self.account_id);
        device_id.copy_from_slice(&[self.device_id.get()]);
        proof.copy_from_slice(self.proof.as_bytes());
        bytes
    }

    /// The account of the queue the subscribe names, as the received bytes.
    #[must_use]
    pub const fn account_id(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account_id
    }

    /// The device of the queue the subscribe names.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The node's check, with the device key it holds for the queue the
    /// subscribe names (or the stand-in key), its own authenticated peer id
    /// and the nonce it drew for this stream. A scalar `s >= L` is refused.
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
        nonce: &ChallengeNonce,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(node_peer_id, &self.account_id, self.device_id, nonce)?;
        device_public_key
            .verify(&signed, &self.proof)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the device key signs, rebuilt from the values the
    /// verifier holds. The account is 32 bytes by type, so the layout is fixed.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn signed_bytes(
        node_peer_id: &[u8],
        account_id: &[u8; ACCOUNT_ID_LEN],
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> {
        node_bound_message(
            INTRO_NOTIFY_DOMAIN,
            node_peer_id,
            &[account_id, &[device_id.get()], nonce.as_bytes()],
        )
    }
}

#[cfg(test)]
mod tests;
