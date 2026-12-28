// SPDX-License-Identifier: AGPL-3.0-only
//! The read proof of an intro queue, `ReadIntro` (ADR 0021 section 2.7): after
//! an "intro read" challenge for the queue key, the device signs with `XEdDSA`
//! by its device authentication key, the active holder of `device_id` in the
//! node's join (ADR 0014 section 2.4), the node-bound message
//! `pigeon.intro-read.v1 || node_peer_id || account_id || device_id || nonce`.
//!
//! The device key is right because the queue is named by the account, and it
//! lets the node refuse a revoked key; for linking it is the temporary bundle's
//! device key. The active holder, the challenge's purpose and the nonce's
//! single use are the node's checks; this module is the signature. Notes: ADR
//! 0021 section 2.5.3, `intro_read_proof.rs`.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::INTRO_READ_DOMAIN;
use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};

use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN};
use crate::error::CryptoError;
use crate::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey;
use crate::identity_records::linking_bundle::temporary_id::{
    LINKING_TEMPORARY_ID_LEN, LinkingTemporaryId,
};
use crate::mailbox_proof::{MailboxProofError, node_bound_fields};

const _: () = assert!(INTRO_READ_DOMAIN.as_bytes().len() == 20);
const _: () = assert!(ACCOUNT_ID_LEN == 32);
// A temporary id fills the same 32-byte slot of the signed bytes.
const _: () = assert!(LINKING_TEMPORARY_ID_LEN == ACCOUNT_ID_LEN);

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
        Self::sign_with(
            &device_public_key,
            |domain, signed| device_key.sign(domain, signed),
            node_peer_id,
            account_id.as_bytes(),
            device_id,
            nonce,
        )
    }

    /// The same proof signed by the temporary device key of a linking
    /// invitation (ADR 0025 section 2.6.4), the key of the temporary intro
    /// queue. Crate-private: only `TemporaryIdentity::sign_intro_read` holds
    /// such a key.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub(crate) fn sign_temporary(
        device_key: &TemporaryDeviceAuthKey,
        node_peer_id: &[u8],
        temporary_id: &LinkingTemporaryId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Self, MailboxProofError> {
        let device_public_key = device_key
            .public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        Self::sign_with(
            &device_public_key,
            |domain, signed| device_key.sign(domain, signed),
            node_peer_id,
            temporary_id.as_bytes(),
            device_id,
            nonce,
        )
    }

    /// The body of both signers: builds the signed fields, signs them with
    /// `sign`, and checks the fresh signature under `device_public_key`
    /// before it is returned. `account_id` is the 32 bytes of an `AccountId` or
    /// of a linking temporary id, the same layout (spec section 3.13.7).
    fn sign_with(
        device_public_key: &DeviceAuthPublicKey,
        sign: impl FnOnce(SigningDomain<DeviceAuth>, &[u8]) -> Result<DeviceAuthSignature, CryptoError>,
        node_peer_id: &[u8],
        account_id: &[u8; ACCOUNT_ID_LEN],
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Self, MailboxProofError> {
        let signed =
            Self::signed_fields_for_account_bytes(node_peer_id, account_id, device_id, nonce)?;
        let signature =
            sign(INTRO_READ_DOMAIN, &signed).map_err(|_| MailboxProofError::Internal)?;
        let proof = Self(signature);
        proof
            .verify_for_account_bytes(
                device_public_key,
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
        self.verify_for_account_bytes(
            device_public_key,
            node_peer_id,
            account_id.as_bytes(),
            device_id,
            nonce,
        )
    }

    /// The node's check for an account it holds only as the 32 raw bytes that
    /// came with the request, such as the temporary account of a linking
    /// queue, which has no stored `IdentityDoc` to rebuild an [`AccountId`]
    /// from. [`AccountId`] has no constructor from raw bytes on purpose, so
    /// this takes the bytes and checks their only canonical property here.
    ///
    /// An account id is a full SHA-256 output (ADR 0001 section 2.9), so every
    /// 32-byte string is a possible value and the length is the whole
    /// canonical form: any other length is refused before a message is built,
    /// so one account has exactly one encoding in the signed bytes. Whether the
    /// account exists is the node's check, as for [`Self::verify`].
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::InvalidSignature`] unless `account_id` is exactly
    /// 32 bytes, and for any signature that does not verify;
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    ///
    /// The account length check runs before the peer id check, so an account of
    /// the wrong length together with a bad peer id returns
    /// [`MailboxProofError::InvalidSignature`], not
    /// [`MailboxProofError::NodePeerId`].
    pub fn verify_for_account_bytes(
        &self,
        device_public_key: &DeviceAuthPublicKey,
        node_peer_id: &[u8],
        account_id: &[u8],
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<(), MailboxProofError> {
        let signed =
            Self::signed_fields_for_account_bytes(node_peer_id, account_id, device_id, nonce)?;
        device_public_key
            .verify(INTRO_READ_DOMAIN, &signed, &self.0)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The bytes that the device key signs after `INTRO_READ_DOMAIN`, rebuilt
    /// from the values the verifier holds.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn signed_fields(
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> {
        Self::signed_fields_for_account_bytes(node_peer_id, account_id.as_bytes(), device_id, nonce)
    }

    /// [`Self::signed_fields`] over raw account bytes; refuses any length but 32
    /// so the layout stays fixed.
    fn signed_fields_for_account_bytes(
        node_peer_id: &[u8],
        account_id: &[u8],
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<Vec<u8>, MailboxProofError> {
        if account_id.len() != ACCOUNT_ID_LEN {
            return Err(MailboxProofError::InvalidSignature);
        }
        node_bound_fields(
            node_peer_id,
            &[account_id, &[device_id.get()], nonce.as_bytes()],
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
