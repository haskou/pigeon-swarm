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
//! - `upgrade`: `plan_upgrade` and the floor header (section 2.5).
//!
//! Public here: the policy and budget values a caller passes in
//! ([`RamPolicy`], [`UnlockBudget`]). The derivation itself is crate-private:
//! callers reach it through [`crate::local_protection`].

pub(crate) mod combine;
pub(crate) mod derivation;
pub(crate) mod header;
pub(crate) mod upgrade;
#[cfg(test)]
mod vectors;

use std::time::Duration;

use crate::error::KdfError;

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

    #[test]
    fn checked_is_the_default_ram_policy() {
        assert_eq!(RamPolicy::default(), RamPolicy::Checked);
    }
}
