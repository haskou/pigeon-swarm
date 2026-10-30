// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox write key `WK` (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 27).
//!
//! A write key is a Curve25519 key pair made by the owner device, one per
//! mailbox and per registration version. Its public half goes into the
//! registration record, signed by the mailbox key; its private half travels
//! only inside an end-to-end encrypted write grant to the devices that may
//! write (section 2.5), through the grant export of [`crate::write_grant`]. It
//! is a different key kind from the mailbox key, with its own list of signing
//! domains (`pigeon.mailbox-put.v1`, [`crate::mailbox_write_proof`]).

use std::fmt;

use pigeon_platform::clock::Clock;
use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, IdentityKeyError};
use crate::keys::{CurvePublicKey, PUBLIC_KEY_LEN};
use crate::local_protection::RootKey;
use crate::mailbox_key::MailboxSignature;
use crate::mailbox_scalar::{CurveScalar, SCALAR_LEN};
use crate::secret_payload::{SecretPayload, SecretPayloadError};

/// Length of the private key of a write grant: the 32-byte scalar.
pub(crate) const PRIVATE_KEY_LEN: usize = SCALAR_LEN;

/// HKDF info of the hedged write key (ADR 0013 row 27, ADR 0001 \[A21\]).
const MAILBOX_WRITE_KEY_RANDOM_DOMAIN: &[u8] = b"pigeon.random.mailbox-write-key.v1";

/// The private half of a mailbox write key pair `WK`.
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`,
/// `PartialEq`, `Serialize` or bytes getter (compile-fail tests in
/// `tests/ui/fail/mailbox_write_key_*.rs`). The private bytes leave it in two
/// ways only: through the grant export of [`crate::write_grant`], into a
/// payload that a libsignal session encrypts, and sealed under the root key for
/// the `SQLCipher` store
/// ([`crate::local_protection::mailbox_key_wrap::WrappedMailboxWriteKey`]).
pub struct MailboxWriteKey(CurveScalar);

impl ZeroizeOnDrop for MailboxWriteKey {}

impl MailboxWriteKey {
    /// A new write key (ADR 0013 row 27), hedged with `HK` when `root_key` is
    /// given and from the operating system generator alone otherwise; see
    /// [`crate::mailbox_key::MailboxKey::generate`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 and
    /// [`CryptoError::Internal`] for a derivation failure. A generator
    /// failure aborts the process instead (ADR 0013 section 3.6).
    pub fn generate(root_key: Option<&RootKey>, clock: &dyn Clock) -> Result<Self, CryptoError> {
        CurveScalar::generate(MAILBOX_WRITE_KEY_RANDOM_DOMAIN, root_key, clock).map(Self)
    }

    /// The public half `WK_public`, in canonical form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub fn public_key(&self) -> Result<MailboxWritePublicKey, CryptoError> {
        self.0.public_key().map(MailboxWritePublicKey)
    }

    /// Signs `message`, which the caller built with the write domain in front.
    /// Crate-private on purpose: the public signing function is the one of the
    /// write proof.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<MailboxSignature, CryptoError> {
        self.0.sign(message).map(MailboxSignature::from_array)
    }

    /// A second holder of the same private key, for a write grant (ADR 0021
    /// section 2.5). Crate-private: the only callers build or parse a grant.
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.duplicate())
    }

    /// Rebuilds a key from the 32 private bytes of a received grant.
    pub(crate) fn from_private_bytes(bytes: &[u8; PRIVATE_KEY_LEN]) -> Self {
        Self(CurveScalar::from_private_bytes(bytes))
    }

    /// Appends the 32 private bytes to `out`. Crate-private: the one caller is
    /// the grant export, which writes into a [`crate::secret_payload::SecretPayload`],
    /// a buffer that only a session can encrypt.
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

    /// The scalar, for the seal of the store and the tests of this crate.
    pub(crate) fn scalar(&self) -> &CurveScalar {
        &self.0
    }

    /// Rebuilds a key from the scalar the store just opened and checked.
    pub(crate) fn from_scalar(scalar: CurveScalar) -> Self {
        Self(scalar)
    }
}

/// The public half of a write key, `WK_public`, in canonical form (ADR 0001
/// section 2.9). Public data held by the nodes that hold the registration, but
/// not written to a log at info level or above (ADR 0021 section 2.1), so
/// `Debug` shows only the first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MailboxWritePublicKey(CurvePublicKey);

impl MailboxWritePublicKey {
    /// Reads a serialized write public key from outside the crate.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] under the same checks as an identity key.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyError> {
        CurvePublicKey::from_serialized(bytes).map(Self)
    }

    /// The 33-byte serialization: `0x05` followed by the X25519 `u` coordinate.
    #[must_use]
    pub fn serialize(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.serialize()
    }

    /// Checks an `XEdDSA` signature over `message`. A scalar `s >= L` is
    /// refused first, so a signature has one encoding.
    pub(crate) fn verify(
        &self,
        message: &[u8],
        signature: &MailboxSignature,
    ) -> Result<(), CryptoError> {
        if self.0.verify_xeddsa(message, signature.as_bytes()) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

impl fmt::Debug for MailboxWritePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MailboxWritePublicKey({:02x}{:02x}{:02x}{:02x}..)",
            self.0.as_bytes()[0],
            self.0.as_bytes()[1],
            self.0.as_bytes()[2],
            self.0.as_bytes()[3]
        )
    }
}

#[cfg(test)]
mod tests;
