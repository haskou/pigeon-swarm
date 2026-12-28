// SPDX-License-Identifier: AGPL-3.0-only
//! The OS-only mailbox keys of the constant-work stand-ins (ADR 0021 section
//! 2.5, ADR 0013 rows 26 and 27): a node answers for an unknown mailbox with
//! the work of a known one, with keys and a registration nobody holds, drawn
//! from the operating system generator alone.
//!
//! [`StandInMailboxKey`] and [`StandInMailboxWriteKey`] are never mailbox keys:
//! no `From`, `Into` or field path into [`crate::mailbox_key::MailboxKey`] or
//! [`crate::mailbox_write_key::MailboxWriteKey`], and no wrap. Their
//! constructors and methods are crate-private: the node gets only
//! [`MailboxPublicKey::stand_in`], [`MailboxWritePublicKey::stand_in`] and
//! `MailboxRegistration::stand_in`, and the private halves are wiped inside
//! this crate. This module is a sibling of `mailbox_key`, `mailbox_write_key`
//! and `mailbox_scalar`, never a child, so their private fields are out of
//! reach (`tests/ui/fail/mailbox_stand_in_*`). Notes: ADR 0013 section 3.9,
//! `mailbox_stand_in.rs`.

use pigeon_proto::signing_domain::{MailboxKey, SigningDomain};
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::error::keys_error;
use crate::mailbox_key::{MailboxPublicKey, MailboxSignature};
use crate::mailbox_write_key::MailboxWritePublicKey;
use crate::random;
use crate::random::AbortingRng;
use crate::secret::Secret;
use pigeon_keys::curve::CurvePrivateKey;

/// The private half of a stand-in mailbox key: OS-only, signs the stand-in
/// registration and nothing else in the product.
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`,
/// `PartialEq`, `Default`, `Serialize` or bytes getter, and no way to seal it
/// or turn it into a `MailboxKey` (compile-fail tests in
/// `tests/ui/fail/mailbox_stand_in_*.rs`).
pub struct StandInMailboxKey(CurvePrivateKey);

impl ZeroizeOnDrop for StandInMailboxKey {}

impl StandInMailboxKey {
    /// A fresh key from the operating system generator alone, drawn straight
    /// into its zeroizing block (ADR 0013 rows 26 and 27: no profile is
    /// unlocked, so there is no `HK` to hedge with). A generator failure
    /// aborts the process (ADR 0013 section 3.6).
    pub(crate) fn generate() -> Self {
        let mut secret = Secret::zeroed();
        random::fill(secret.fill_in_place());
        let key = CurvePrivateKey::new(secret);
        Self(key)
    }

    /// The public half, in canonical form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<MailboxPublicKey, CryptoError> {
        self.0
            .public_key()
            .map(MailboxPublicKey::from_curve)
            .map_err(keys_error)
    }

    /// Signs `domain || fields` as a mailbox key does, for the one caller
    /// `MailboxRegistration::stand_in`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(
        &self,
        domain: SigningDomain<MailboxKey>,
        fields: &[u8],
    ) -> Result<MailboxSignature, CryptoError> {
        self.0
            .sign(&[domain.as_bytes(), fields].concat(), &mut AbortingRng)
            .map(MailboxSignature::from_array)
            .map_err(keys_error)
    }
}

/// The private half of a stand-in write key: OS-only, used for its public
/// half only. The same secret-type rules as [`StandInMailboxKey`]; it cannot
/// sign, be sealed or become a `MailboxWriteKey`.
pub struct StandInMailboxWriteKey(CurvePrivateKey);

impl ZeroizeOnDrop for StandInMailboxWriteKey {}

impl StandInMailboxWriteKey {
    /// A fresh key from the operating system generator alone; see
    /// [`StandInMailboxKey::generate`].
    pub(crate) fn generate() -> Self {
        let mut secret = Secret::zeroed();
        random::fill(secret.fill_in_place());
        let key = CurvePrivateKey::new(secret);
        Self(key)
    }

    /// The public half, in canonical form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<MailboxWritePublicKey, CryptoError> {
        self.0
            .public_key()
            .map(MailboxWritePublicKey::from_curve)
            .map_err(keys_error)
    }
}

#[cfg(test)]
mod tests;
