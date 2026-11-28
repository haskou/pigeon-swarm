// SPDX-License-Identifier: AGPL-3.0-only
//! The password KDF of ADR 0002: Argon2id over the NFKC password, the header
//! that carries its parameters, the raise-on-unlock policy and the HKDF
//! combination with the hardware factor (spec §3.3).
//!
//! This module is the **only** place in the product that names the `argon2`
//! types (`clippy.toml` forbids them everywhere else, and the architecture
//! guard allows the one suppression only below `src/kdf`). The forbidden
//! one-shot and PHC entry points stay forbidden here too: the derivation goes
//! through `Argon2::hash_password_into_with_memory` with a matrix this module
//! allocates fallibly and wipes (ADR 0002 section 2.4).
//!
//! - `header`: the 30-byte header, its strict reader window (section 2.3);
//! - `derivation`: `pw_key`, the mandatory sequence of section 2.4;
//! - `combine`: the unlock labels and wrap keys (section 2.6, ADR 0008 2.9);
//! - `upgrade`: `plan_upgrade` and the floor header (section 2.5);
//! - [`cost`]: the cost policy a wrap is read, written, raised and derived
//!   with: [`cost::KdfCost::PRODUCTION`] in every product build, and the
//!   gated test cost of the section 2.3 amendment 2026-11-10.
//!
//! Public here: the policy and budget values a caller passes in
//! ([`RamPolicy`], [`UnlockBudget`]) and the errors of the derivation
//! ([`KdfError`], [`HeaderError`]), and the cost policy an unlock
//! environment carries ([`cost::KdfCost`]). The derivation itself is crate-private:
//! callers reach it through [`crate::local_protection`].

pub(crate) mod combine;
pub mod cost;
pub(crate) mod derivation;
pub(crate) mod header;
pub(crate) mod upgrade;
#[cfg(test)]
mod vectors;

use std::time::Duration;

use thiserror::Error;

/// Bytes per KiB: the unit of `m` in the header and of the memory probe
/// arithmetic (ADR 0002 sections 2.3-2.5).
pub(crate) const BYTES_PER_KIB: u64 = 1024;

/// Whether the advisory free-RAM check of ADR 0002 section 2.4 step 2 applies.
///
/// `Checked` is the default of every call. `Proceed` exists for one purpose
/// only: the user pressed "Try anyway" on the dialog of a
/// [`KdfError::NotEnoughMemory`] (section 2.4 rules (a)-(d)). It covers exactly
/// one call, is never persisted and is never chosen by code: every
/// non-interactive path (the raise of section 2.5, password change, re-wraps)
/// uses `Checked` internally whatever the caller passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RamPolicy {
    /// Refuse, without allocating, when the probe reads less than the matrix
    /// plus the 256 MiB headroom (a retryable, advisory error).
    #[default]
    Checked,
    /// Ignore the probe for this one call; only the fallible allocation can
    /// still fail.
    Proceed,
}

/// The unlock time budget of the raise policy (ADR 0002 section 2.5 step 3).
///
/// A value of the validated configuration file: 250 to 3000 ms, default
/// 1000 ms. A raised `m` must keep the measured Argon2 time, scaled linearly,
/// within this budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockBudget(Duration);

impl UnlockBudget {
    /// Smallest accepted budget (ADR 0002 section 2.5).
    pub const MIN: Duration = Duration::from_millis(250);
    /// Largest accepted budget (ADR 0002 section 2.5).
    pub const MAX: Duration = Duration::from_millis(3000);
    /// The default budget (ADR 0002 section 2.5).
    pub const DEFAULT: Self = Self(Duration::from_millis(1000));

    /// A budget read from the configuration file.
    ///
    /// # Errors
    ///
    /// [`KdfError::BudgetOutOfRange`] outside 250..=3000 ms.
    pub fn new(budget: Duration) -> Result<Self, KdfError> {
        if (Self::MIN..=Self::MAX).contains(&budget) {
            Ok(Self(budget))
        } else {
            Err(KdfError::BudgetOutOfRange)
        }
    }

    /// The budget as a duration.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

impl Default for UnlockBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a KDF header was refused before any work (ADR 0002 section 2.3).
///
/// Every variant is final: the header is outside what a v1 writer produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HeaderError {
    /// Not exactly 30 bytes.
    #[error("the KDF header has the wrong length")]
    Length,
    /// `alg` is not 1.
    #[error("unknown KDF algorithm id")]
    Alg,
    /// `version` is not 0x13.
    #[error("unknown Argon2 version")]
    Version,
    /// `m` is below 256 MiB.
    #[error("KDF memory below the floor")]
    MemoryBelowFloor,
    /// `m` is above 1 GiB.
    #[error("KDF memory above the cap")]
    MemoryAboveCap,
    /// `m` is not a multiple of 64 MiB.
    #[error("KDF memory is not a 64 MiB step")]
    MemoryNotStep,
    /// `t` is not 3.
    #[error("KDF passes are not 3")]
    TimeNotFixed,
    /// `p` is not 4.
    #[error("KDF lanes are not 4")]
    LanesNotFixed,
}

/// Why a password-key derivation did not run or failed (ADR 0002 section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KdfError {
    /// The header is outside the reader window; final.
    #[error("invalid KDF header")]
    Header(#[from] HeaderError),
    /// Advisory and retryable: the memory probe reads less than the matrix plus
    /// the 256 MiB headroom. Nothing was allocated. The UI offers Retry and
    /// Try anyway (`RamPolicy::Proceed` for one call).
    #[error("not enough free memory for the password key ({available} of {needed} bytes)")]
    NotEnoughMemory {
        /// Bytes the check asked for (matrix plus headroom).
        needed: u64,
        /// Bytes the probe reported.
        available: u64,
    },
    /// Retryable: the matrix could not be allocated.
    #[error("the password key memory could not be allocated")]
    AllocFailed,
    /// Argon2 refused its parameters or inputs.
    #[error("the password key derivation failed")]
    Argon2,
    /// An unlock budget outside 250 to 3000 ms (ADR 0002 section 2.5).
    #[error("the unlock time budget is outside 250 to 3000 ms")]
    BudgetOutOfRange,
    /// An internal derivation step failed (unreachable in practice).
    #[error("an internal key derivation step failed")]
    Internal,
}

impl KdfError {
    /// Whether the UI offers Retry: only the memory errors are; header errors
    /// are final in every policy (ADR 0002 section 2.4).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::NotEnoughMemory { .. } | Self::AllocFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_accepts_250_to_3000_ms_and_defaults_to_1000() {
        assert_eq!(UnlockBudget::default().get(), Duration::from_millis(1000));
        for millis in [250, 1000, 3000] {
            let budget = Duration::from_millis(millis);
            assert_eq!(UnlockBudget::new(budget).map(UnlockBudget::get), Ok(budget));
        }
        for millis in [0, 249, 3001, 60_000] {
            assert_eq!(
                UnlockBudget::new(Duration::from_millis(millis)),
                Err(KdfError::BudgetOutOfRange)
            );
        }
    }

    /// ADR 0002 section 2.4 step 2: a call that takes the default policy gets
    /// the advisory free-RAM check. A 256 MiB matrix needs 512 MiB free with
    /// the 256 MiB headroom, so a reading of 511 MiB is refused before any
    /// allocation (a `Proceed` default would start the derivation instead).
    #[test]
    fn the_default_ram_policy_refuses_a_raise_that_does_not_fit() {
        const MIB: u64 = 1024 * 1024;
        let password = crate::password::Password::for_unlock("correct horse battery staple")
            .expect("valid password");
        let header =
            header::KdfHeader::with_memory(262_144, [0; header::SALT_LEN]).expect("the floor");
        let reading = pigeon_platform::memory::MemInfo {
            available: 511 * MIB,
            total: 16 * 1024 * MIB,
        };
        assert_eq!(
            derivation::pw_key(&password, &header, Some(reading), RamPolicy::default()).err(),
            Some(KdfError::NotEnoughMemory {
                needed: 512 * MIB,
                available: 511 * MIB,
            })
        );
    }

    #[test]
    fn a_header_refusal_names_itself_and_leaves_its_cause_to_the_source() {
        let error = KdfError::from(HeaderError::Length);
        assert_eq!(error.to_string(), "invalid KDF header");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("the KDF header has the wrong length".to_owned())
        );
    }
}
