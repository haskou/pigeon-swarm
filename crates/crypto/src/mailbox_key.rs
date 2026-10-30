// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox key `MK`, the mailbox id and the `XEdDSA` signature type of the
//! mailbox keys (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 26).
//!
//! A mailbox key is a Curve25519 key pair made for one mailbox on one device.
//! It is never the device authentication key, the identity key or any key in
//! a record, and never derived from them or from the seed. Its private half
//! stays inside this type: [`MailboxKey`] leaves it only sealed under the root
//! key for the `SQLCipher` store ([`crate::local_protection::mailbox_key_wrap`],
//! ADR 0021 section 2.2, ADR 0001 `[A23]`). The mailbox id is the `SHA-256` of a fixed prefix
//! and the validated public half, so only the holder of `MK` can register that
//! id (section 2.1, "Self-certifying id").
//!
//! `MK` signs only its registered domains (`pigeon.mailbox-keys.v1` in
//! [`crate::mailbox_registration`] and `pigeon.mailbox-read.v1` in
//! [`crate::mailbox_read_proof`]); there is no public "sign these bytes"
//! method.

use std::fmt;

use pigeon_platform::clock::Clock;
use pigeon_proto::mailbox::MailboxId;
use sha2::{Digest as _, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, IdentityKeyError};
use crate::keys::{CurvePublicKey, PUBLIC_KEY_LEN};
use crate::local_protection::RootKey;
use crate::mailbox_scalar::CurveScalar;

/// Length of an `XEdDSA` signature in bytes.
pub const MAILBOX_SIGNATURE_LEN: usize = 64;

/// Hash prefix of the mailbox id (ADR 0021 section 2.1, ADR 0001 \[A21\]).
const MAILBOX_ID_PREFIX: &[u8] = b"pigeon.mailbox-id.v1";

/// HKDF info of the hedged mailbox key (ADR 0013 row 26, ADR 0001 \[A21\]).
const MAILBOX_KEY_RANDOM_DOMAIN: &[u8] = b"pigeon.random.mailbox-key.v1";

/// The private half of a mailbox key pair `MK`.
///
/// Made once per mailbox and kept in the device's database for as long as the
/// mailbox exists. A secret type: zeroized on drop, no `Debug`, `Display`,
/// `Clone`, `PartialEq`, `Serialize` or bytes getter, and no function that
/// returns the private bytes in clear. They leave the type only encrypted, as
/// a [`crate::local_protection::mailbox_key_wrap::WrappedMailboxKey`]
/// (compile-fail tests in `tests/ui/fail/mailbox_key_*.rs`).
pub struct MailboxKey(CurveScalar);

impl ZeroizeOnDrop for MailboxKey {}

impl MailboxKey {
    /// A new mailbox key (ADR 0013 row 26).
    ///
    /// Pass the `root_key` of the unlocked profile to hedge the key with `HK`;
    /// pass `None` when no profile is unlocked and the key comes from the
    /// operating system generator alone. `clock` supplies the process start
    /// time of the hedged context the first time a hedged key is made.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 and
    /// [`CryptoError::Internal`] for a derivation failure. A generator
    /// failure aborts the process instead (ADR 0013 section 3.6).
    pub fn generate(root_key: Option<&RootKey>, clock: &dyn Clock) -> Result<Self, CryptoError> {
        CurveScalar::generate(MAILBOX_KEY_RANDOM_DOMAIN, root_key, clock).map(Self)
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

    /// Signs `message`, which the caller built with a registered domain in
    /// front. Crate-private on purpose: the public signing functions are the
    /// ones of the registered domains.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<MailboxSignature, CryptoError> {
        self.0.sign(message).map(MailboxSignature::from_array)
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
        CurvePublicKey::from_serialized(bytes).map(Self)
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

    /// Checks an `XEdDSA` signature over `message`. A scalar `s >= L` is
    /// refused first, so a signature has one encoding.
    pub(crate) fn verify(
        &self,
        message: &[u8],
        signature: &MailboxSignature,
    ) -> Result<(), CryptoError> {
        if self.0.verify_xeddsa(message, &signature.0) {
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
