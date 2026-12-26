// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox key `MK`, the mailbox id and the `XEdDSA` signature type of the
//! mailbox keys (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 26).
//!
//! A Curve25519 pair for one mailbox on one device, never another key and never
//! derived from one or the seed; its private half leaves only sealed
//! (`mailbox_key_wrap`, ADR 0001 `[A23]`). The mailbox id is the `SHA-256` of a
//! prefix and the validated public half, so only the holder of `MK` can
//! register it. Two constructors: [`MailboxKey::generate`] takes the root key
//! and hedges with `HK`; [`MailboxKey::open_sealed`] decrypts into the block of
//! `mailbox_scalar.rs`. The field is private to this file, held by its digest
//! in `tests/capability_files.txt`. Stand-ins ([`crate::mailbox_stand_in`])
//! never convert into it. `MK` signs only under its registered domains, held by
//! the type of the domain, through [`crate::mailbox_registration`],
//! [`crate::mailbox_read_proof`], [`crate::mailbox_confirm_proof`] and
//! [`crate::mailbox_notify_proof`]. Notes: ADR 0013 section 3.9,
//! `mailbox_key.rs`.

use std::fmt;

use pigeon_platform::clock::Clock;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::signing_domain::{self, SigningDomain};
use sha2::{Digest as _, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::error::public_key_error;
use crate::error::{CryptoError, IdentityKeyError, LocalProtectionError};
use crate::local_protection::RootKey;
use crate::local_protection::mailbox_key_wrap::WrappedMailboxKey;
use crate::mailbox_scalar::{CurveScalar, ScalarOpening};
use crate::mailbox_stand_in::StandInMailboxKey;
use crate::random::HedgeDomain;
use pigeon_keys::curve::CurvePublicKey;
use pigeon_keys::curve::PUBLIC_KEY_LEN;

/// Length of an `XEdDSA` signature in bytes.
pub const MAILBOX_SIGNATURE_LEN: usize = 64;

/// Hash prefix of the mailbox id (ADR 0021 section 2.1, ADR 0001 \[A21\]).
const MAILBOX_ID_PREFIX: &[u8] = b"pigeon.mailbox-id.v1";

/// The permission of [`MailboxKey::open_sealed`] to open a scalar sealed
/// under the root key (`mailbox_scalar::CurveScalar::open_sealed`). Its field
/// is private to this file, so no other module of the crate opens a sealed
/// mailbox key or any other record sealed under the root key through that
/// opener.
pub(crate) struct MailboxKeyOpening(());

/// The private half of a mailbox key pair `MK`.
///
/// Made once per mailbox and kept in the device's database for as long as the
/// mailbox exists. Built only by [`Self::generate`] (hedged with `HK`) and
/// [`Self::open_sealed`] (the stored key, decrypted in place). A secret type: zeroized on drop, no `Debug`, `Display`,
/// `Clone`, `PartialEq`, `Serialize` or bytes getter, and no function that
/// returns the private bytes in clear, in a product build: they leave the type
/// only encrypted, as a
/// [`crate::local_protection::mailbox_key_wrap::WrappedMailboxKey`]
/// (compile-fail tests in `tests/ui/fail/mailbox_key_*.rs`); tests read them
/// through `canary_bytes`.
pub struct MailboxKey(CurveScalar);

impl ZeroizeOnDrop for MailboxKey {}

impl MailboxKey {
    /// A new mailbox key for the unlocked profile of `root_key`, hedged with
    /// its client hedge key `HK` (ADR 0013 row 26, section 3.2): `S = HK`, `X`
    /// empty, domain `pigeon.random.mailbox-key.v1`, `context` = process start
    /// time (read once from `clock`) ‖ counter of this domain. The key stays
    /// unpredictable if either the operating system generator or `HK` is good.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 and
    /// [`CryptoError::Internal`] for a derivation failure. A generator
    /// failure aborts the process instead (ADR 0013 section 3.6).
    pub fn generate(root_key: &RootKey, clock: &dyn Clock) -> Result<Self, CryptoError> {
        CurveScalar::generate(HedgeDomain::MailboxKey, root_key, clock).map(Self)
    }

    /// Opens a mailbox key sealed by [`Self::wrap`] with the root key just
    /// unlocked, for the mailbox whose public half the store holds. The
    /// scalar is decrypted straight into its key block inside
    /// `mailbox_scalar.rs` and returned only when the tag verifies and its
    /// public half is `public_key`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, a sealed write key
    /// or any other kind of record, or another public half than the one the
    /// key was sealed for); [`LocalProtectionError::Malformed`] when the tag
    /// verified but the opened scalar is not the key of `public_key`.
    pub fn open_sealed(
        root_key: &RootKey,
        wrapped: &WrappedMailboxKey,
        public_key: &MailboxPublicKey,
    ) -> Result<Self, LocalProtectionError> {
        let public = public_key.serialize();
        CurveScalar::open_sealed(
            ScalarOpening::MailboxKey(MailboxKeyOpening(()), wrapped),
            root_key,
            &public_key.mailbox_id(),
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

    /// The public half `MK_public`, in canonical form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub fn public_key(&self) -> Result<MailboxPublicKey, CryptoError> {
        self.0.public_key().map(MailboxPublicKey)
    }

    /// Signs `domain || fields`. The type of `domain` admits only a registered
    /// domain of this key kind. Crate-private on purpose: the public signing
    /// functions are the ones of the registered domains.
    pub(crate) fn sign(
        &self,
        domain: SigningDomain<signing_domain::MailboxKey>,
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
        domain: SigningDomain<signing_domain::MailboxKey>,
        fields: &[u8],
    ) -> Result<MailboxSignature, CryptoError> {
        self.sign(domain, fields)
    }

    /// A key of the given scalar, for the frozen vectors of the tests.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: &[u8; crate::mailbox_scalar::SCALAR_LEN]) -> Self {
        Self(CurveScalar::from_private_bytes(bytes))
    }

    /// The scalar, read only, for the seal of the store and the tests of this
    /// crate.
    pub(crate) fn scalar(&self) -> &CurveScalar {
        &self.0
    }
}

/// The public half of a mailbox key, `MK_public`, in canonical form: 33 bytes,
/// type byte `0x05`, canonical encoding (ADR 0001 section 2.9). Public data,
/// but not written to a log at info level or above (ADR 0021 section 2.1), so
/// `Debug` shows only the first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MailboxPublicKey(CurvePublicKey);

impl MailboxPublicKey {
    /// Reads a serialized mailbox public key from outside the crate.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] under the same checks as an identity key: exact
    /// length, type byte, readable, canonical, one encoding.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyError> {
        CurvePublicKey::from_serialized(bytes)
            .map(Self)
            .map_err(public_key_error)
    }

    /// The public half of a fresh mailbox key that nobody holds, for the
    /// constant-work stand-ins of the node (the stand-in read key of
    /// `read_auth`): the private scalar is drawn from the operating system
    /// generator alone (no profile is unlocked, ADR 0013 row 26) as a
    /// [`StandInMailboxKey`] and dropped, so wiped, before this returns.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces. A generator failure aborts the process
    /// (ADR 0013 section 3.6).
    pub fn stand_in() -> Result<Self, CryptoError> {
        StandInMailboxKey::generate().public_key()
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

    /// The mailbox id of this key: `SHA-256("pigeon.mailbox-id.v1" || MK_public)`
    /// (ADR 0021 section 2.1). Only a validated key reaches this function.
    #[must_use]
    pub fn mailbox_id(&self) -> MailboxId {
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(MAILBOX_ID_PREFIX.len() + PUBLIC_KEY_LEN);
        let mut hasher = Sha256::new();
        hasher.update(MAILBOX_ID_PREFIX);
        hasher.update(self.0.as_bytes());
        MailboxId::new(hasher.finalize().into())
    }

    /// Checks an `XEdDSA` signature over `domain || fields`. A scalar `s >= L`
    /// is refused first, so a signature has one encoding.
    pub(crate) fn verify(
        &self,
        domain: SigningDomain<signing_domain::MailboxKey>,
        fields: &[u8],
        signature: &MailboxSignature,
    ) -> Result<(), CryptoError> {
        let message = [domain.as_bytes(), fields].concat();
        if self.0.verify_xeddsa(&message, &signature.0) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

impl fmt::Debug for MailboxPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MailboxPublicKey({:02x}{:02x}{:02x}{:02x}..)",
            self.0.as_bytes()[0],
            self.0.as_bytes()[1],
            self.0.as_bytes()[2],
            self.0.as_bytes()[3]
        )
    }
}

/// The mailbox id of a serialized mailbox public key from outside the crate:
/// the canonical-form check of ADR 0001 section 2.9 first, then the hash. A
/// value that is not a canonical key has no id (one key, one id).
///
/// # Errors
///
/// [`IdentityKeyError`] for any key that [`MailboxPublicKey::from_serialized`]
/// refuses.
pub fn mailbox_id_of(mailbox_public_key: &[u8]) -> Result<MailboxId, IdentityKeyError> {
    MailboxPublicKey::from_serialized(mailbox_public_key).map(|key| key.mailbox_id())
}

/// An `XEdDSA` signature by a mailbox key or a write key: exactly 64 bytes.
/// Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxSignature([u8; MAILBOX_SIGNATURE_LEN]);

impl MailboxSignature {
    /// Wraps a signature that this crate just made.
    pub(crate) const fn from_array(bytes: [u8; MAILBOX_SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    /// Reads a signature received from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] unless the input is exactly 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; MAILBOX_SIGNATURE_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// The 64 signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MAILBOX_SIGNATURE_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests;
