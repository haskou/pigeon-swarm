// SPDX-License-Identifier: AGPL-3.0-only
//! The write key another device gave this account (ADR 0021 section 2.5, ADR
//! 0013 row 30, card PS-864, user decision 2026-11-01 on SL-HOLD863).
//!
//! A grant record holds 32 private bytes that the granter chose. They become a
//! [`ReceivedWriteKey`], never a [`crate::mailbox_write_key::MailboxWriteKey`]:
//! the hedge of ADR 0013 row 27 covers the keys this device makes, and a key
//! read from a record has only the quality the granter gave it. The two types
//! have no conversion in either direction, so a received key does not reach
//! what takes an own key: [`crate::write_grant::WriteGrant::new`],
//! `MailboxWriteKey::wrap`, the store of the account's own mailboxes.
//!
//! A received key does three things: it signs `Put` proofs
//! ([`crate::mailbox_write_proof::PutSigner`]), it goes on inside a
//! [`crate::secret_payload::SecretPayload`] to another device of the account
//! ([`crate::write_grant::ReceivedWriteGrant`]), and it is sealed under the
//! root key as its own kind
//! ([`crate::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey`]).
//! It is built by the grant reader and by [`ReceivedWriteKey::open_sealed`]
//! only. The field is private to this file, held by its reviewed digest in
//! `tests/capability_files.txt`.

use pigeon_proto::mailbox::MailboxId;
use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, LocalProtectionError};
use crate::local_protection::RootKey;
use crate::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey;
use crate::mailbox_key::MailboxSignature;
use crate::mailbox_scalar::{CurveScalar, SCALAR_LEN, ScalarOpening};
use crate::mailbox_write_key::MailboxWritePublicKey;
use crate::mailbox_write_proof::{PutSigner, sealed};
use crate::secret_payload::{SecretPayload, SecretPayloadError};

/// The permission of [`ReceivedWriteKey::open_sealed`] to open a scalar sealed
/// under the root key (`mailbox_scalar::CurveScalar::open_sealed`). Its field
/// is private to this file, so no other module of the crate opens a sealed
/// received key through that opener.
pub(crate) struct ReceivedWriteKeyOpening(());

/// The private half of a write key read from a grant.
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`, `Copy`,
/// `PartialEq`, `Hash`, `Default`, `Serialize`, `Deserialize` or bytes getter
/// (compile-fail tests in `tests/ui/fail/received_write_key_*.rs`), and no
/// `From` or `Into` with [`crate::mailbox_write_key::MailboxWriteKey`]
/// (`tests/ui/fail/received_key_conversions.rs`).
pub struct ReceivedWriteKey(CurveScalar);

impl ZeroizeOnDrop for ReceivedWriteKey {}

impl ReceivedWriteKey {
    /// Opens a received key sealed by [`Self::wrap`] with the root key just
    /// unlocked, for the mailbox and the registration version (public half)
    /// the store holds. The scalar is decrypted straight into its key block
    /// inside `mailbox_scalar.rs` and returned only when the tag verifies and
    /// its public half is `public_key`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, a sealed own write
    /// key or any other kind of record, or another mailbox id or public half
    /// than the ones the key was sealed for);
    /// [`LocalProtectionError::Malformed`] when the tag verified but the opened
    /// scalar is not the key of `public_key`.
    pub fn open_sealed(
        root_key: &RootKey,
        wrapped: &WrappedReceivedWriteKey,
        mailbox_id: &MailboxId,
        public_key: &MailboxWritePublicKey,
    ) -> Result<Self, LocalProtectionError> {
        let public = public_key.serialize();
        CurveScalar::open_sealed(
            ScalarOpening::ReceivedWriteKey(ReceivedWriteKeyOpening(())),
            root_key,
            &wrapped.nonce(),
            &wrapped.associated_data(mailbox_id, &public),
            &wrapped.sealed(),
            &public,
        )
        .map(Self)
    }

    /// The public half, in canonical form: what the registration of the
    /// mailbox lists when the grant is good.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which a
    /// clamped scalar never produces.
    pub fn public_key(&self) -> Result<MailboxWritePublicKey, CryptoError> {
        self.0.public_key().map(MailboxWritePublicKey::from_curve)
    }

    /// The key of the 32 private bytes of a grant record (ADR 0021 section 2.5).
    /// Crate-private: the one caller is the grant reader of `write_grant.rs`.
    pub(crate) fn from_grant_bytes(bytes: &[u8; SCALAR_LEN]) -> Self {
        Self(CurveScalar::from_private_bytes(bytes))
    }

    /// A second holder of the same private key, for a received grant.
    /// Crate-private: the only caller builds a grant.
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.duplicate())
    }

    /// Appends the 32 private bytes to `out`. Crate-private: the one caller is
    /// the grant export, which writes into a [`SecretPayload`], a buffer that
    /// only a session can encrypt.
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::Full`] when the 32 bytes do not fit; nothing is
    /// written then.
    pub(crate) fn append_private_bytes_to(
        &self,
        out: &mut SecretPayload,
    ) -> Result<(), SecretPayloadError> {
        self.0.append_to(out)
    }

    /// The scalar, read only, for the seal of the store and the tests of this
    /// crate.
    pub(crate) fn scalar(&self) -> &CurveScalar {
        &self.0
    }
}

impl sealed::Sealed for ReceivedWriteKey {}

impl PutSigner for ReceivedWriteKey {
    fn write_public_key(&self) -> Result<MailboxWritePublicKey, CryptoError> {
        self.public_key()
    }

    #[expect(
        private_interfaces,
        reason = "the sealed signer: the message type is private to this crate (SL-ACCEPT864 A2)"
    )]
    fn sign_put(
        &self,
        message: &sealed::SignedPutMessage,
    ) -> Result<MailboxSignature, CryptoError> {
        self.0
            .sign(message.as_bytes())
            .map(MailboxSignature::from_array)
    }
}

#[cfg(test)]
mod tests;
