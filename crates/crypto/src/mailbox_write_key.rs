// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox write key `WK` (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 27).
//!
//! A write key is a Curve25519 key pair made by the owner device, one per
//! mailbox and per registration version. Its public half goes into the
//! registration record, signed by the mailbox key; its private half travels
//! only inside an end-to-end encrypted write grant to the devices that may
//! write (section 2.5), through the grant export of [`crate::write_grant`], in
//! a product build; tests read it through `canary_bytes`. It
//! is a different key kind from the mailbox key, with its own list of signing
//! domains (`pigeon.mailbox-put.v1`, [`crate::mailbox_write_proof`]).
//!
//! **Constructors (ADR 0013 row 27, card PS-741).** As for the mailbox key: a
//! write key this device makes comes from [`MailboxWriteKey::generate`], which
//! takes the root key of the unlocked profile (never an `Option`) and hedges
//! the scalar with `HK`, and a stored key from [`MailboxWriteKey::open_sealed`],
//! which decrypts inside `mailbox_scalar.rs`. A key another device made is never
//! this type: a write grant yields a
//! [`crate::received_write_key::ReceivedWriteKey`], with no conversion into this
//! type (card PS-864, user decision 2026-11-01 on SL-HOLD863). The field is
//! private to this file, held by its reviewed digest in
//! `tests/capability_files.txt`; OS-only write keys exist only as
//! [`crate::mailbox_stand_in::StandInMailboxWriteKey`], with no conversion into
//! this type and no sealing, and the node gets their public halves through
//! [`MailboxWritePublicKey::stand_in`].

use std::fmt;

use pigeon_platform::clock::Clock;
use zeroize::ZeroizeOnDrop;

use pigeon_proto::mailbox_id::MailboxId;

use crate::error::{CryptoError, IdentityKeyError, LocalProtectionError};
use crate::keys::{CurvePublicKey, PUBLIC_KEY_LEN};
use crate::local_protection::RootKey;
use crate::local_protection::mailbox_key_wrap::WrappedMailboxWriteKey;
use crate::mailbox_key::MailboxSignature;
use crate::mailbox_scalar::{CurveScalar, SCALAR_LEN, ScalarOpening};
use crate::mailbox_stand_in::StandInMailboxWriteKey;
use crate::mailbox_write_proof::{PutSigner, sealed};
use crate::secret_payload::{SecretPayload, SecretPayloadError};

/// Length of the private key of a write grant: the 32-byte scalar.
pub(crate) const PRIVATE_KEY_LEN: usize = SCALAR_LEN;

/// HKDF info of the hedged write key (ADR 0013 row 27, ADR 0001 \[A21\]).
const MAILBOX_WRITE_KEY_RANDOM_DOMAIN: &[u8] = b"pigeon.random.mailbox-write-key.v1";

/// The permission of [`MailboxWriteKey::open_sealed`] to open a scalar sealed
/// under the root key (`mailbox_scalar::CurveScalar::open_sealed`). Its field
/// is private to this file, so no other module of the crate opens a sealed
/// write key or any other record sealed under the root key through that
/// opener (card PS-741).
pub(crate) struct MailboxWriteKeyOpening(());

/// The private half of a mailbox write key pair `WK`.
///
/// A secret type: zeroized on drop, no `Debug`, `Display`, `Clone`,
/// `PartialEq`, `Serialize` or bytes getter (compile-fail tests in
/// `tests/ui/fail/mailbox_write_key_*.rs`). In a product build the private
/// bytes leave it in two ways only: through the grant export of
/// [`crate::write_grant`], into a payload that a libsignal session encrypts,
/// and sealed under the root key for the `SQLCipher` store
/// ([`crate::local_protection::mailbox_key_wrap::WrappedMailboxWriteKey`]);
/// tests read them through `canary_bytes`.
pub struct MailboxWriteKey(CurveScalar);

impl ZeroizeOnDrop for MailboxWriteKey {}

impl MailboxWriteKey {
    /// A new write key for the unlocked profile of `root_key`, hedged with its
    /// client hedge key `HK` (ADR 0013 row 27, section 3.2): domain
    /// `pigeon.random.mailbox-write-key.v1`, the context of
    /// [`crate::mailbox_key::MailboxKey::generate`] with the counter of this
    /// domain.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 and
    /// [`CryptoError::Internal`] for a derivation failure. A generator
    /// failure aborts the process instead (ADR 0013 section 3.6).
    pub fn generate(root_key: &RootKey, clock: &dyn Clock) -> Result<Self, CryptoError> {
        CurveScalar::generate(MAILBOX_WRITE_KEY_RANDOM_DOMAIN, root_key, clock).map(Self)
    }

    /// Opens a write key sealed by [`Self::wrap`] with the root key just
    /// unlocked, for the mailbox and the registration version (public half)
    /// the store holds. The scalar is decrypted straight into its key block
    /// inside `mailbox_scalar.rs` and returned only when the tag verifies and
    /// its public half is `public_key`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, a sealed mailbox
    /// key or any other kind of record, or another mailbox id or public half
    /// than the ones the key was sealed for);
    /// [`LocalProtectionError::Malformed`] when the tag verified but the opened
    /// scalar is not the key of `public_key`.
    pub fn open_sealed(
        root_key: &RootKey,
        wrapped: &WrappedMailboxWriteKey,
        mailbox_id: &MailboxId,
        public_key: &MailboxWritePublicKey,
    ) -> Result<Self, LocalProtectionError> {
        let public = public_key.serialize();
        CurveScalar::open_sealed(
            ScalarOpening::MailboxWriteKey(MailboxWriteKeyOpening(()), wrapped),
            root_key,
            mailbox_id,
            &public,
        )
        .map(Self)
    }

    /// A key from the operating system generator alone, for tests only:
    /// compiled for the unit tests of this crate and with the `test-support`
    /// feature, which a product build never enables (`tools/guards` rule
    /// `crypto-test-support`, the standalone member check of PS-782 and
    /// `tools/dev/product-artifact-check.sh`).
    ///
    /// # Errors
    ///
    /// None in practice: a generator failure aborts the process (ADR 0013
    /// section 3.6). The `Result` keeps the signature of [`Self::generate`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn generate_for_tests() -> Result<Self, CryptoError> {
        Ok(Self(CurveScalar::generate_for_tests()))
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
    /// section 2.5). Crate-private: the only caller builds a grant.
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.duplicate())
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

    /// A key of the given scalar, for the frozen vectors of the tests.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: &[u8; SCALAR_LEN]) -> Self {
        Self(CurveScalar::from_private_bytes(bytes))
    }

    /// The scalar, read only, for the seal of the store and the tests of this
    /// crate.
    pub(crate) fn scalar(&self) -> &CurveScalar {
        &self.0
    }
}

impl sealed::Sealed for MailboxWriteKey {}

impl PutSigner for MailboxWriteKey {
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
        self.sign(message.as_bytes())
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

    /// The public half of a fresh write key that nobody holds, for the
    /// constant-work stand-ins (the stand-in write key of the node's
    /// `mailbox_v1` write path and of `MailboxRegistration::stand_in`): the
    /// private scalar is drawn from the operating system generator alone (no
    /// profile is unlocked, ADR 0013 row 27) as a [`StandInMailboxWriteKey`]
    /// and dropped, so wiped, before this returns.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces. A generator failure aborts the process
    /// (ADR 0013 section 3.6).
    pub fn stand_in() -> Result<Self, CryptoError> {
        StandInMailboxWriteKey::generate().public_key()
    }

    /// Wraps a public half this crate just derived (a [`CurvePublicKey`] is
    /// canonical by construction).
    pub(crate) const fn from_curve(key: CurvePublicKey) -> Self {
        Self(key)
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
