// SPDX-License-Identifier: AGPL-3.0-only
//! The write proof of a `Put` (ADR 0021 section 2.5).
//!
//! The write key `WK` signs, with `XEdDSA`:
//!
//! ```text
//! pigeon.mailbox-put.v1 || mailbox_id (32) || u64 timestamp_ms (BE) || SHA-256(blob) (32)
//! ```
//!
//! 93 signed bytes, every field of fixed length. The proof is not bound to a
//! node, so the node that first takes the blob and every replica verify the same
//! proof. The timestamp is milliseconds since the Unix epoch on the sender's
//! clock; its bounds (300 s, replica treatment, the confirm floor) belong to the
//! node. This module is the cryptographic half of step 6 of the node's check
//! order: the digest of the blob and the signature under the **current** write
//! key of the registration (canonical scalar, `s < L`). The digest is computed
//! here, because only `pigeon-crypto` names a hash (ADR 0004).
//!
//! Who signs is [`PutSigner`], a sealed trait of the two write key types: the
//! key this device made and the key it read from a grant (card PS-864). The
//! trait is not an `XEdDSA` oracle: its signing method takes a message that only
//! [`MailboxWriteProof::sign`] builds, always with the write domain in front.

use std::fmt;

use pigeon_proto::mailbox_id::{MAILBOX_ID_BYTES, MailboxId};
use pigeon_proto::mailbox_v1::MAILBOX_PUT_DOMAIN;
use sha2::{Digest as _, Sha256};

use crate::error::CryptoError;
use crate::mailbox_key::{MAILBOX_SIGNATURE_LEN, MailboxSignature};
use crate::mailbox_proof::MailboxProofError;
use crate::mailbox_write_key::MailboxWritePublicKey;

/// Length of a blob digest: a full `SHA-256` output.
pub const BLOB_DIGEST_LEN: usize = 32;

/// Length of the timestamp inside the signed and the stored bytes: a
/// big-endian `u64` (ADR 0021 section 2.5).
const TIMESTAMP_LEN: usize = size_of::<u64>();

/// Bytes of the signed message: the domain, the mailbox id, the timestamp, the
/// digest (ADR 0021 section 2.5: 93 bytes).
pub const WRITE_PROOF_SIGNED_LEN: usize =
    MAILBOX_PUT_DOMAIN.len() + MAILBOX_ID_BYTES + TIMESTAMP_LEN + BLOB_DIGEST_LEN;

/// Bytes of a stored proof: the timestamp and the signature (ADR 0021 section
/// 2.5: 72 bytes, stored with the blob so a replica can verify it later).
pub const WRITE_PROOF_STORED_LEN: usize = TIMESTAMP_LEN + MAILBOX_SIGNATURE_LEN;

const _: () = assert!(MAILBOX_PUT_DOMAIN.len() == 21);
const _: () = assert!(WRITE_PROOF_SIGNED_LEN == 93);
const _: () = assert!(WRITE_PROOF_STORED_LEN == 72);

/// A key that signs `Put` proofs: `MailboxWriteKey` or `ReceivedWriteKey`.
///
/// Sealed: no type of another crate can implement it, so 32 bytes of a caller's
/// choice do not reach [`MailboxWriteProof::sign`] dressed as a signer
/// (`tests/ui/fail/put_signer_implemented_outside.rs`). `Sync`, so a borrowed
/// `&dyn PutSigner` crosses the `Send` future of a port.
#[expect(
    private_bounds,
    private_interfaces,
    reason = "the sealed-trait pattern: another crate must not name, implement or call these (SL-ACCEPT864 A2)"
)]
pub trait PutSigner: sealed::Sealed + Sync {
    /// The public half of the key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical.
    fn write_public_key(&self) -> Result<MailboxWritePublicKey, CryptoError>;

    /// Signs a message that only [`MailboxWriteProof::sign`] builds, so no
    /// caller outside this crate reaches it with bytes of its choice, through a
    /// generic, `dyn` or a concrete key (SL-ACCEPT864 A2,
    /// `tests/ui/fail/put_signer_chosen_message.rs`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    fn sign_put(&self, message: &sealed::SignedPutMessage)
    -> Result<MailboxSignature, CryptoError>;
}

/// The two names of [`PutSigner`] that another crate must not name.
pub(crate) mod sealed {
    use super::WRITE_PROOF_SIGNED_LEN;

    /// The supertrait of [`super::PutSigner`].
    pub(crate) trait Sealed {}

    /// The bytes a write key signs: built only inside `mailbox_write_proof.rs`,
    /// from [`super::MailboxWriteProof::signed_bytes`], so the write domain
    /// `pigeon.mailbox-put.v1` is always in front (ADR 0021 section 2.5).
    pub(crate) struct SignedPutMessage([u8; WRITE_PROOF_SIGNED_LEN]);

    impl SignedPutMessage {
        /// Wraps bytes the caller of this module rebuilt from the fields.
        pub(super) const fn new(bytes: [u8; WRITE_PROOF_SIGNED_LEN]) -> Self {
            Self(bytes)
        }

        /// The bytes to sign, for the two key types.
        pub(crate) const fn as_bytes(&self) -> &[u8; WRITE_PROOF_SIGNED_LEN] {
            &self.0
        }
    }
}

/// The `SHA-256` of a blob, as the write proof signs it and as a node keeps it
/// in its duplicate and confirmed sets (ADR 0021 section 2.8). Public data; its
/// `Debug` shows only the first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobDigest([u8; BLOB_DIGEST_LEN]);

impl BlobDigest {
    /// The digest of `blob`.
    #[must_use]
    pub fn of(blob: &[u8]) -> Self {
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(blob.len());
        Self(Sha256::digest(blob).into())
    }

    /// Reads a digest that was stored or received.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::DigestLength`] unless the input is exactly 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MailboxProofError> {
        <[u8; BLOB_DIGEST_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| MailboxProofError::DigestLength)
    }

    /// The 32 digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; BLOB_DIGEST_LEN] {
        &self.0
    }
}

impl fmt::Debug for BlobDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BlobDigest({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// A write proof: the sender's timestamp and the write key's signature over
/// the mailbox id, that timestamp and the blob digest. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxWriteProof {
    timestamp_ms: u64,
    signature: MailboxSignature,
}

impl MailboxWriteProof {
    /// Signs a `Put` of `blob` into `mailbox_id` at `timestamp_ms` with the
    /// write key.
    ///
    /// The signature is checked before the proof is returned (a write check),
    /// so a signing fault never leaves the device. `XEdDSA` signatures are
    /// randomized: two proofs for the same fields differ.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::Internal`] if signing fails or the fresh signature
    /// does not verify.
    pub fn sign<Signer: PutSigner + ?Sized>(
        write_key: &Signer,
        mailbox_id: &MailboxId,
        timestamp_ms: u64,
        blob: &[u8],
    ) -> Result<Self, MailboxProofError> {
        let write_public_key = write_key
            .write_public_key()
            .map_err(|_| MailboxProofError::Internal)?;
        let digest = BlobDigest::of(blob);
        let signed = Self::signed_bytes(mailbox_id, timestamp_ms, &digest);
        let signature = write_key
            .sign_put(&sealed::SignedPutMessage::new(signed))
            .map_err(|_| MailboxProofError::Internal)?;
        let proof = Self {
            timestamp_ms,
            signature,
        };
        proof
            .verify(&write_public_key, mailbox_id, &digest)
            .map_err(|_| MailboxProofError::Internal)?;
        Ok(proof)
    }

    /// Reads a proof received from outside, field by field.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::InvalidSignature`] unless the signature is exactly
    /// 64 bytes. The signature itself is checked by [`Self::verify`].
    pub fn from_parts(timestamp_ms: u64, signature: &[u8]) -> Result<Self, MailboxProofError> {
        Ok(Self {
            timestamp_ms,
            signature: MailboxSignature::from_bytes(signature)
                .map_err(|_| MailboxProofError::InvalidSignature)?,
        })
    }

    /// Reads the 72 bytes a node stores with a blob: the timestamp (big
    /// endian) and the signature.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::StoredProofLength`] unless the input is exactly 72
    /// bytes.
    pub fn from_stored_bytes(bytes: &[u8]) -> Result<Self, MailboxProofError> {
        let stored = <[u8; WRITE_PROOF_STORED_LEN]>::try_from(bytes)
            .map_err(|_| MailboxProofError::StoredProofLength)?;
        let (timestamp, signature) = stored.split_at(TIMESTAMP_LEN);
        let timestamp_ms = u64::from_be_bytes(
            <[u8; TIMESTAMP_LEN]>::try_from(timestamp)
                .map_err(|_| MailboxProofError::StoredProofLength)?,
        );
        Self::from_parts(timestamp_ms, signature)
    }

    /// The node's cryptographic check: the signature under the current write
    /// key of the registration, over bytes rebuilt from `mailbox_id`, the
    /// proof's timestamp and the digest of the received blob (ADR 0021 section
    /// 2.5 step 6). A scalar `s >= L` is refused.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::InvalidSignature`] for any signature that does not
    /// verify: another key, mailbox, blob or timestamp included.
    pub fn verify(
        &self,
        write_public_key: &MailboxWritePublicKey,
        mailbox_id: &MailboxId,
        digest: &BlobDigest,
    ) -> Result<(), MailboxProofError> {
        let signed = Self::signed_bytes(mailbox_id, self.timestamp_ms, digest);
        write_public_key
            .verify(&signed, &self.signature)
            .map_err(|_| MailboxProofError::InvalidSignature)
    }

    /// The 93 bytes that the write key signs, rebuilt from the fields (a
    /// receiver never takes them from the sender).
    #[must_use]
    pub fn signed_bytes(
        mailbox_id: &MailboxId,
        timestamp_ms: u64,
        digest: &BlobDigest,
    ) -> [u8; WRITE_PROOF_SIGNED_LEN] {
        let mut bytes = [0_u8; WRITE_PROOF_SIGNED_LEN];
        let domain_end = MAILBOX_PUT_DOMAIN.len();
        let id_end = domain_end + MAILBOX_ID_BYTES;
        let timestamp_end = id_end + TIMESTAMP_LEN;
        bytes[..domain_end].copy_from_slice(MAILBOX_PUT_DOMAIN);
        bytes[domain_end..id_end].copy_from_slice(mailbox_id.as_bytes());
        bytes[id_end..timestamp_end].copy_from_slice(&timestamp_ms.to_be_bytes());
        bytes[timestamp_end..].copy_from_slice(digest.as_bytes());
        bytes
    }

    /// The 72 bytes a node stores with the blob: the timestamp (big endian)
    /// then the signature.
    #[must_use]
    pub fn to_stored_bytes(&self) -> [u8; WRITE_PROOF_STORED_LEN] {
        let mut bytes = [0_u8; WRITE_PROOF_STORED_LEN];
        bytes[..TIMESTAMP_LEN].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        bytes[TIMESTAMP_LEN..].copy_from_slice(self.signature.as_bytes());
        bytes
    }

    /// The sender's clock reading in milliseconds since the Unix epoch.
    #[must_use]
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }

    /// The signature by the write key.
    #[must_use]
    pub fn signature(&self) -> &MailboxSignature {
        &self.signature
    }
}

#[cfg(test)]
mod tests;
