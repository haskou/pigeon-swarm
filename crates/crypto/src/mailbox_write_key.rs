// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox write key `WK` (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 27):
//! a Curve25519 pair made by the owner device per mailbox and registration
//! version. Its public half is in the registration record, signed by `MK`; its
//! private half travels only inside an end-to-end encrypted write grant
//! ([`crate::write_grant`]); tests use `canary_bytes`. It signs only under
//! `pigeon.mailbox-put.v1` ([`crate::mailbox_write_proof`]), the one domain of
//! its key kind.
//!
//! Constructors (row 27): [`MailboxWriteKey::generate`] takes the root key and
//! hedges with `HK`; [`MailboxWriteKey::open_sealed`] decrypts inside
//! `mailbox_scalar.rs`. A key another device made is a
//! [`crate::received_write_key::ReceivedWriteKey`], never this type. The field
//! is private to this file, held by its digest in `tests/capability_files.txt`;
//! OS-only write keys are [`crate::mailbox_stand_in::StandInMailboxWriteKey`],
//! with no conversion and no sealing ([`MailboxWritePublicKey::stand_in`]).
//! Notes: ADR 0013 section 3.9, `mailbox_write_key.rs`.

use std::fmt;

use pigeon_platform::clock::Clock;
use zeroize::ZeroizeOnDrop;

use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::signing_domain::{self, SigningDomain};

use crate::error::public_key_error;
use crate::error::{CryptoError, IdentityKeyError, LocalProtectionError};
use crate::local_protection::RootKey;
use crate::local_protection::mailbox_key_wrap::WrappedMailboxWriteKey;
use crate::mailbox_key::MailboxSignature;
use crate::mailbox_scalar::{CurveScalar, SCALAR_LEN, ScalarOpening};
use crate::mailbox_stand_in::StandInMailboxWriteKey;
use crate::mailbox_write_proof::{PutSigner, sealed};
use crate::random::HedgeDomain;
use crate::secret_payload::{SecretPayload, SecretPayloadError};
use pigeon_keys::curve::CurvePublicKey;
use pigeon_keys::curve::PUBLIC_KEY_LEN;

/// Length of the private key of a write grant: the 32-byte scalar.
pub(crate) const PRIVATE_KEY_LEN: usize = SCALAR_LEN;

/// The permission of [`MailboxWriteKey::open_sealed`] to open a scalar sealed
/// under the root key (`mailbox_scalar::CurveScalar::open_sealed`). Its field
/// is private to this file, so no other module of the crate opens a sealed
/// write key or any other record sealed under the root key through that
/// opener.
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
        CurveScalar::generate(HedgeDomain::MailboxWriteKey, root_key, clock).map(Self)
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
    /// `crypto-test-support`, `tools/dev/product-member-check.sh` and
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

    /// Signs `domain || fields`. The type of `domain` admits only a registered
    /// domain of this key kind. Crate-private on purpose: the public signing
    /// function is the one of the write proof.
    pub(crate) fn sign(
        &self,
        domain: SigningDomain<signing_domain::MailboxWriteKey>,
        fields: &[u8],
    ) -> Result<MailboxSignature, CryptoError> {
        self.0
            .sign(domain, fields)
            .map(MailboxSignature::from_array)
    }

    /// [`Self::sign`] for the compile-fail cases, which are other crates and
    /// show that no domain of another key kind reaches it. Test-only.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    #[cfg(any(test, feature = "test-support"))]
    pub fn sign_for_tests(
        &self,
        domain: SigningDomain<signing_domain::MailboxWriteKey>,
        fields: &[u8],
    ) -> Result<MailboxSignature, CryptoError> {
        self.sign(domain, fields)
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
        reason = "the sealed signer: the type of the fields is private to this crate"
    )]
    fn sign_put(
        &self,
        domain: SigningDomain<signing_domain::MailboxWriteKey>,
        fields: &sealed::PutFields,
    ) -> Result<MailboxSignature, CryptoError> {
        self.sign(domain, fields.as_bytes())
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
        CurvePublicKey::from_serialized(bytes)
            .map(Self)
            .map_err(public_key_error)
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

    /// Checks an `XEdDSA` signature over `domain || fields`. A scalar `s >= L`
    /// is refused first, so a signature has one encoding.
    pub(crate) fn verify(
        &self,
        domain: SigningDomain<signing_domain::MailboxWriteKey>,
        fields: &[u8],
        signature: &MailboxSignature,
    ) -> Result<(), CryptoError> {
        let message = [domain.as_bytes(), fields].concat();
        if self.0.verify_xeddsa(&message, signature.as_bytes()) {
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
