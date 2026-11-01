// SPDX-License-Identifier: AGPL-3.0-only
//! The OS-only mailbox keys of the constant-work stand-ins (ADR 0021 section
//! 2.5, ADR 0013 rows 26 and 27, card PS-741).
//!
//! A node answers a request for an unknown mailbox with the same work as for a
//! known one, so it needs a mailbox public key, a write public key and a
//! signed registration that nobody holds the keys of. No profile is unlocked
//! there, so the keys come from the operating system generator alone. They are
//! never mailbox keys: [`StandInMailboxKey`] and [`StandInMailboxWriteKey`]
//! are separate types with no `From`, `Into` or field path into
//! [`crate::mailbox_key::MailboxKey`] or
//! [`crate::mailbox_write_key::MailboxWriteKey`], and no wrap for the store.
//! Their constructors and methods are crate-private: the node receives only the
//! public results, [`MailboxPublicKey::stand_in`],
//! [`MailboxWritePublicKey::stand_in`] and
//! `MailboxRegistration::stand_in`, and the private halves are dropped, so
//! wiped, inside this crate.
//!
//! This module is a sibling of `mailbox_key`, `mailbox_write_key` and
//! `mailbox_scalar`, never a child, so the private fields of the real key
//! types and of their scalar are out of its reach: a `pub(crate)` wrapper here
//! that returned a real key would not compile (`tests/ui/fail/mailbox_stand_in_*`).

use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::keys::CurvePrivateKey;
use crate::mailbox_key::{MailboxPublicKey, MailboxSignature};
use crate::mailbox_write_key::MailboxWritePublicKey;
use crate::random;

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
        let mut key = CurvePrivateKey::zeroed();
        random::fill(key.fill_in_place());
        Self(key)
    }

    /// The public half, in canonical form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<MailboxPublicKey, CryptoError> {
        self.0.public_key().map(MailboxPublicKey::from_curve)
    }

    /// Signs `message`, which the caller built with the registration domain in
    /// front (`MailboxRegistration::stand_in`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<MailboxSignature, CryptoError> {
        self.0.sign(message).map(MailboxSignature::from_array)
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
        let mut key = CurvePrivateKey::zeroed();
        random::fill(key.fill_in_place());
        Self(key)
    }

    /// The public half, in canonical form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<MailboxWritePublicKey, CryptoError> {
        self.0.public_key().map(MailboxWritePublicKey::from_curve)
    }
}

#[cfg(test)]
mod tests;
