// SPDX-License-Identifier: AGPL-3.0-only
//! The private curve scalar behind `MailboxKey`, `MailboxWriteKey` and
//! `ReceivedWriteKey` (ADR 0021 sections 2.1, 2.5 and 2.9, ADR 0013 rows 26, 27
//! and 30): one crate-private type for hedged generation, opening a sealed key,
//! the public half and an `XEdDSA` signature. Each public key type wraps it
//! with its own signing domains, and none exposes the bytes.
//!
//! This file owns the key block: a scalar is made hedged with `HK`
//! ([`CurveScalar::generate`], which takes the root key, never an `Option`) or
//! decrypted from its sealed record ([`CurveScalar::open_sealed`]) straight
//! into a zeroizing block that becomes the scalar by value; no writable block
//! leaves the file. There is no OS-only constructor; the stand-ins
//! are other types (`crate::mailbox_stand_in`). This file is held by its digest
//! in `tests/capability_files.txt`. Notes: ADR 0013 section 3.9,
//! `mailbox_scalar.rs`.

use pigeon_platform::clock::Clock;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::signing_domain::SigningDomain;
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, LocalProtectionError, keys_error};
use crate::local_protection::RootKey;
use crate::local_protection::hedge_key::HedgeKey;
use crate::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey;
use crate::local_protection::mailbox_key_wrap::{WrappedMailboxKey, WrappedMailboxWriteKey};
use crate::local_protection::seal::scalar::open_scalar_under_root_key;
use crate::mailbox_key::MailboxKeyOpening;
use crate::mailbox_write_key::MailboxWriteKeyOpening;
use crate::random::AbortingRng;
use crate::random::HedgeDomain;
use crate::random::process_context::{PROCESS, ProcessState};
use crate::received_write_key::ReceivedWriteKeyOpening;
use crate::secret::Secret;
use crate::secret_payload::{SecretPayload, SecretPayloadError};
use pigeon_keys::curve::{
    CurvePrivateKey, CurvePublicKey, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};

/// Length of the private scalar: libsignal clamps 32 bytes when it reads them.
pub(crate) const SCALAR_LEN: usize = PRIVATE_KEY_LEN;

/// The permission to open a scalar sealed under the root key
/// (`local_protection::seal::scalar::open_scalar_under_root_key`), with the
/// record of that kind: the opener chooses the label from the variant, and no
/// caller passes an AAD. Each variant holds
/// a token whose field is private to the file of its key type
/// ([`MailboxKeyOpening`] in `mailbox_key.rs`, [`MailboxWriteKeyOpening`] in
/// `mailbox_write_key.rs`, [`ReceivedWriteKeyOpening`] in
/// `received_write_key.rs`), so only the `open_sealed` of those three types can
/// open one: no other module of the crate decrypts a record sealed under the
/// root key through this file (the pattern of `device_auth::SealedKeyOpening`).
#[expect(
    clippy::enum_variant_names,
    reason = "each variant is named after the key type that asks"
)]
pub(crate) enum ScalarOpening<'record> {
    /// Asked by `MailboxKey::open_sealed`.
    MailboxKey(MailboxKeyOpening, &'record WrappedMailboxKey),
    /// Asked by `MailboxWriteKey::open_sealed`.
    MailboxWriteKey(MailboxWriteKeyOpening, &'record WrappedMailboxWriteKey),
    /// Asked by `ReceivedWriteKey::open_sealed`.
    ReceivedWriteKey(ReceivedWriteKeyOpening, &'record WrappedReceivedWriteKey),
}

/// A 32-byte private scalar in the locked block of a `Secret`. No `Debug`, `Display`,
/// `Clone`, `PartialEq`, `Serialize` or bytes getter.
pub(crate) struct CurveScalar(CurvePrivateKey);

impl ZeroizeOnDrop for CurveScalar {}

impl CurveScalar {
    /// A new scalar for `domain` (row 26 or 27),
    /// hedged with `HK`, the client hedge key of the unlocked profile of
    /// `root_key` (ADR 0013 section 3.2, rows 26 and 27): it stays
    /// unpredictable if either the operating system generator or `HK` is
    /// good. There is no unhedged variant: a key made with no profile unlocked
    /// is a stand-in of another type (`crate::mailbox_stand_in`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] from the
    /// first reading of the clock or the derivation of `HK`. A generator
    /// failure aborts the process instead (ADR 0013 section 3.6).
    pub(crate) fn generate(
        domain: HedgeDomain,
        root_key: &RootKey,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        Self::generate_in(&PROCESS, domain, root_key, clock)
    }

    /// [`Self::generate`] with the process state given, so a test can use its
    /// own counter.
    fn generate_in(
        state: &ProcessState,
        domain: HedgeDomain,
        root_key: &RootKey,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        let mut secret = Secret::zeroed();
        // ADR 0013 rows 26 and 27: `S = HK`, `X` empty, `context = start time
        // ‖ counter of this domain`, through the one helper of rows 3, 9, 26
        // and 27.
        let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;
        state.hedged(domain, hedge_key.inner(), clock, secret.fill_in_place())?;
        Ok(Self(CurvePrivateKey::new(secret)))
    }

    /// Opens a scalar sealed under `root_key`, for the key file that holds
    /// `permission`. The bytes are decrypted straight into the block of the
    /// new value, inside this file, and the value is returned only when the
    /// AES-256-GCM tag verifies and its public half is `public_key`; otherwise
    /// the block is dropped, and so wiped, before the error leaves. No caller
    /// ever gets a writable block.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify; [`LocalProtectionError::Malformed`] when it verified but the
    /// opened scalar is not the key of `public_key`.
    pub(crate) fn open_sealed(
        permission: ScalarOpening<'_>,
        root_key: &RootKey,
        mailbox_id: &MailboxId,
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<Self, LocalProtectionError> {
        let mut secret = Secret::zeroed();
        open_scalar_under_root_key(
            permission,
            root_key,
            mailbox_id,
            public_key,
            secret.fill_in_place(),
        )?;
        let scalar = Self(CurvePrivateKey::new(secret));
        let derived = scalar
            .public_key()
            .map_err(|_| LocalProtectionError::Malformed)?;
        if bool::from(derived.as_bytes().ct_eq(public_key)) {
            Ok(scalar)
        } else {
            Err(LocalProtectionError::Malformed)
        }
    }

    /// A scalar from the operating system generator alone, for tests only:
    /// compiled for the unit tests of this crate and with the `test-support`
    /// feature, which a product build never enables (`tools/guards` rule
    /// `crypto-test-support`, `tools/dev/product-member-check.sh` and
    /// `tools/dev/product-artifact-check.sh`).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn generate_for_tests() -> Self {
        let mut secret = Secret::zeroed();
        crate::random::fill(secret.fill_in_place());
        Self(CurvePrivateKey::new(secret))
    }

    /// The canonical public half.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<CurvePublicKey, CryptoError> {
        self.0.public_key().map_err(keys_error)
    }

    /// An `XEdDSA` signature over `domain || fields`, randomized from the
    /// aborting draw path. The key type around this scalar fixes the kind `K`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign<K>(
        &self,
        domain: SigningDomain<K>,
        fields: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
        self.0
            .sign(&[domain.as_bytes(), fields].concat(), &mut AbortingRng)
            .map_err(keys_error)
    }

    /// An `XEdDSA` signature over `message` as it is, for the unit tests that
    /// forge a signature under a wrong domain or with the wrong key kind.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    #[cfg(test)]
    pub(crate) fn sign_whole_message(
        &self,
        message: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
        self.0.sign(message, &mut AbortingRng).map_err(keys_error)
    }

    /// A second block with the same 32 bytes, filled in place (no stack copy).
    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.duplicate())
    }

    /// A scalar from 32 bytes that a verified session delivered, copied
    /// straight into the zeroizing block. Not a key by itself: the one way it
    /// becomes one is `ReceivedWriteKey::from_grant_bytes`, for the grant reader
    /// of `write_grant.rs` (ADR 0021 section 2.5). It never becomes
    /// a `MailboxKey` or a `MailboxWriteKey`: their fields are private to their
    /// files, which are held by their reviewed digests.
    pub(crate) fn from_private_bytes(bytes: &[u8; SCALAR_LEN]) -> Self {
        let mut secret = Secret::zeroed();
        secret.fill_in_place().copy_from_slice(bytes);
        Self(CurvePrivateKey::new(secret))
    }

    /// Appends the 32 bytes to `out`, from the locked block to the payload's
    /// zeroizing buffer. `out` refuses the write when it has no room, so it
    /// never reallocates and leaves no unwiped copy.
    pub(crate) fn append_to(&self, out: &mut SecretPayload) -> Result<(), SecretPayloadError> {
        out.extend_from_slice(self.0.expose())
    }

    /// Read access to the 32 bytes, for the seal of the store
    /// (`local_protection::mailbox_key_wrap`), the tests of this crate and
    /// `canary_bytes`, the test-build reader of the private bytes (unit tests
    /// and the feature `test-support` only).
    pub(crate) fn expose(&self) -> &[u8; SCALAR_LEN] {
        self.0.expose()
    }
}

#[cfg(test)]
mod tests;
