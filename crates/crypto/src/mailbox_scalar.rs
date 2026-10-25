// SPDX-License-Identifier: AGPL-3.0-only
//! The private curve scalar behind `MailboxKey` and `MailboxWriteKey` (ADR 0021
//! sections 2.1 and 2.9, ADR 0013 rows 26 and 27).
//!
//! One crate-private type holds the 32 bytes and does the three jobs both keys
//! share: hedged generation, the public half, and an `XEdDSA` signature. The two
//! public key types wrap it, so each has its own type and its own list of
//! signing domains (a mailbox key never signs for the write key and the other
//! way round), and neither exposes the bytes.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use libsignal_protocol::PrivateKey;
use pigeon_platform::clock::Clock;
use zeroize::ZeroizeOnDrop;

use crate::clock::epoch_millis;
use crate::curve_key::{self, PublicKeyBytes, SIGNATURE_LEN};
use crate::error::CryptoError;
use crate::local_protection::RootKey;
use crate::local_protection::hedge_key::HedgeKey;
use crate::random::{self, AbortingRng};
use crate::secret::Secret;
use crate::secret_payload::{SecretPayload, SecretPayloadError};

/// Length of the private scalar: libsignal clamps 32 bytes when it reads them.
pub(crate) const SCALAR_LEN: usize = 32;

/// What the process remembers between hedged mailbox keys: when it first made
/// one and how many it made (ADR 0013 section 3.2, "values made many times").
/// One static for the product; the tests make their own.
pub(crate) struct ProcessState {
    start_millis: OnceLock<u64>,
    counter: AtomicU64,
}

/// The state of this process.
static PROCESS: ProcessState = ProcessState::new();

impl ProcessState {
    /// A state with no start time read yet and the counter at 0.
    pub(crate) const fn new() -> Self {
        Self {
            start_millis: OnceLock::new(),
            counter: AtomicU64::new(0),
        }
    }

    /// The context for the next key: the start time of the process (read from
    /// `clock` once, on the first call) and the next value of the counter.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] when the
    /// first reading of the clock fails.
    pub(crate) fn next_context(&self, clock: &dyn Clock) -> Result<ProcessContext, CryptoError> {
        let start_millis = if let Some(start) = self.start_millis.get() {
            *start
        } else {
            let now = epoch_millis(clock)?;
            *self.start_millis.get_or_init(|| now)
        };
        Ok(ProcessContext {
            start_millis,
            counter: self.counter.fetch_add(1, Ordering::Relaxed),
        })
    }
}

/// The `context` of a hedged mailbox key (ADR 0013 rows 26 and 27): the
/// process start time and a process counter, so a constant `R` still gives
/// distinct keys inside one process and across restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcessContext {
    start_millis: u64,
    counter: u64,
}

impl ProcessContext {
    /// `u64` BE start time followed by `u64` BE counter: 16 fixed-length bytes,
    /// one encoding per value (ADR 0013 section 3.2, "Canonical inputs").
    fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0_u8; 16];
        bytes[..8].copy_from_slice(&self.start_millis.to_be_bytes());
        bytes[8..].copy_from_slice(&self.counter.to_be_bytes());
        bytes
    }
}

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
        domain: &[u8],
        root_key: Option<&RootKey>,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        Self::generate_in(&PROCESS, domain, root_key, clock)
    }

    /// [`Self::generate`] with the process state given, so a test can use its
    /// own counter.
    fn generate_in(
        state: &ProcessState,
        domain: &[u8],
        root_key: Option<&RootKey>,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        let mut scalar = Self(Secret::zeroed());
        match root_key {
            Some(root_key) => {
                let context = state.next_context(clock)?;
                let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;
                scalar.fill_hedged(domain, hedge_key.expose(), context);
            }
            None => random::fill(scalar.0.fill_in_place()),
        }
        Ok(scalar)
    }

    /// The hedged derivation of ADR 0013 rows 26 and 27 for a given `HK` and
    /// context: `S = HK`, `X` empty, `context = start time ‖ counter`.
    fn fill_hedged(&mut self, domain: &[u8], hedge_key: &[u8; 32], context: ProcessContext) {
        random::hedged(
            domain,
            hedge_key,
            &[],
            &[&context.to_bytes()],
            self.0.fill_in_place(),
        );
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
