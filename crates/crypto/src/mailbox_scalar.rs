// SPDX-License-Identifier: AGPL-3.0-only
//! The private curve scalar behind `MailboxKey` and `MailboxWriteKey` (ADR 0021
//! sections 2.1 and 2.9, ADR 0013 rows 26 and 27).
//!
//! One crate-private type holds the 32 bytes and does the three jobs both keys
//! share: hedged generation, the public half, and an `XEdDSA` signature. The two
//! public key types wrap it, so each has its own type and its own list of
//! signing domains (a mailbox key never signs for the write key and the other
//! way round), and neither exposes the bytes.

use libsignal_protocol::PrivateKey;
use pigeon_platform::clock::Clock;
use zeroize::ZeroizeOnDrop;

use crate::curve_key::{self, PublicKeyBytes, SIGNATURE_LEN};
use crate::error::CryptoError;
use crate::local_protection::RootKey;
use crate::local_protection::hedge_key::HedgeKey;
use crate::random::process_context::{PROCESS, ProcessState};
use crate::random::{self, AbortingRng};
use crate::secret::Secret;
use crate::secret_payload::{SecretPayload, SecretPayloadError};

/// Length of the private scalar: libsignal clamps 32 bytes when it reads them.
pub(crate) const SCALAR_LEN: usize = 32;

/// A 32-byte private scalar in zeroizing heap storage. No `Debug`, `Display`,
/// `Clone`, `PartialEq`, `Serialize` or bytes getter.
pub(crate) struct CurveScalar(Secret<[u8; SCALAR_LEN]>);

impl ZeroizeOnDrop for CurveScalar {}

impl CurveScalar {
    /// A new scalar for `domain` (a registered `pigeon.random.*` string).
    ///
    /// With a `root_key` (a profile is unlocked) the value is hedged with
    /// `HK`, the client hedge key (ADR 0013 section 3.2): it stays
    /// unpredictable if either the operating system generator or `HK` is
    /// good. Without one it is 32 bytes from the aborting OS draw path (ADR
    /// 0013 section 3.4: no device secret exists yet).
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] from the
    /// first reading of the clock or the derivation of `HK`. A generator
    /// failure aborts the process instead (ADR 0013 section 3.6).
    pub(crate) fn generate(
        domain: &'static [u8],
        root_key: Option<&RootKey>,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        Self::generate_in(&PROCESS, domain, root_key, clock)
    }

    /// [`Self::generate`] with the process state given, so a test can use its
    /// own counter.
    fn generate_in(
        state: &ProcessState,
        domain: &'static [u8],
        root_key: Option<&RootKey>,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        let mut scalar = Self(Secret::zeroed());
        match root_key {
            Some(root_key) => {
                // ADR 0013 rows 26 and 27: `S = HK`, `X` empty, `context =
                // start time ‖ counter of this domain`, through the one helper
                // of rows 3, 9, 26 and 27.
                let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;
                state.hedged(domain, hedge_key.expose(), clock, scalar.0.fill_in_place())?;
            }
            None => random::fill(scalar.0.fill_in_place()),
        }
        Ok(scalar)
    }

    /// The canonical public half.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<PublicKeyBytes, CryptoError> {
        let public = self
            .private_key()?
            .public_key()
            .map_err(|_| CryptoError::Internal)?;
        curve_key::from_libsignal(&public).map_err(|_| CryptoError::Internal)
    }

    /// An `XEdDSA` signature over `message`, randomized from the aborting draw
    /// path. The caller has already put the signing domain in `message`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
        let mut rng = AbortingRng;
        let signature = self
            .private_key()?
            .calculate_signature(message, &mut rng)
            .map_err(|_| CryptoError::Internal)?;
        <[u8; SIGNATURE_LEN]>::try_from(&*signature).map_err(|_| CryptoError::Internal)
    }

    /// A second block with the same 32 bytes, filled in place (no stack copy).
    pub(crate) fn duplicate(&self) -> Self {
        let mut copy = Self(Secret::zeroed());
        copy.0.fill_in_place().copy_from_slice(self.0.expose());
        copy
    }

    /// A scalar from 32 bytes that a verified session delivered, copied
    /// straight into the zeroizing block.
    pub(crate) fn from_private_bytes(bytes: &[u8; SCALAR_LEN]) -> Self {
        let mut scalar = Self(Secret::zeroed());
        scalar.0.fill_in_place().copy_from_slice(bytes);
        scalar
    }

    /// Appends the 32 bytes to `out`, heap to heap. `out` refuses the write
    /// when it has no room, so it never reallocates and leaves no unwiped copy.
    pub(crate) fn append_to(&self, out: &mut SecretPayload) -> Result<(), SecretPayloadError> {
        out.extend_from_slice(self.0.expose())
    }

    /// An all-zero scalar for the store to fill in place when it opens a
    /// sealed key (`local_protection::mailbox_key_wrap`). Not a valid key
    /// until filled: it never leaves that function unfilled.
    pub(crate) fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// Write access to the 32 bytes, so the store can decrypt straight into the
    /// zeroizing block (no stack copy of the private bytes).
    pub(crate) fn fill_in_place(&mut self) -> &mut [u8; SCALAR_LEN] {
        self.0.fill_in_place()
    }

    /// Read access to the 32 bytes, for the seal of the store
    /// (`local_protection::mailbox_key_wrap`) and the tests of this crate.
    pub(crate) fn expose(&self) -> &[u8; SCALAR_LEN] {
        self.0.expose()
    }

    fn private_key(&self) -> Result<PrivateKey, CryptoError> {
        PrivateKey::deserialize(self.0.expose()).map_err(|_| CryptoError::Internal)
    }
}

#[cfg(test)]
mod tests;
