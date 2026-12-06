// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock time budget of a client (ADR 0002 section 2.5 step 3).

use std::{fmt, time::Duration};

use pigeon_crypto::kdf::UnlockBudget as CryptoUnlockBudget;

use crate::error::KdfCause;

/// The unlock time budget of the raise of the stored Argon2id memory cost: 250 to 3000 ms,
/// default 1000 ms. A raised `m` must keep the measured Argon2 time, scaled linearly, within it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnlockBudget(CryptoUnlockBudget);

impl UnlockBudget {
    /// Smallest accepted budget.
    pub const MIN: Duration = CryptoUnlockBudget::MIN;
    /// Largest accepted budget.
    pub const MAX: Duration = CryptoUnlockBudget::MAX;
    /// The default budget.
    pub const DEFAULT: Self = Self(CryptoUnlockBudget::DEFAULT);

    /// A budget read from the configuration file.
    ///
    /// # Errors
    /// [`KdfCause`] outside 250..=3000 ms.
    pub fn new(budget: Duration) -> Result<Self, KdfCause> {
        CryptoUnlockBudget::new(budget).map(Self).map_err(KdfCause)
    }

    /// The budget as a duration.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0.get()
    }

    /// The budget as the lower crates hold it.
    pub(crate) const fn to_crypto(self) -> CryptoUnlockBudget {
        self.0
    }

    /// The budget as this crate holds it.
    #[cfg(test)]
    pub(crate) const fn from_crypto(budget: CryptoUnlockBudget) -> Self {
        Self(budget)
    }
}

impl Default for UnlockBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Debug for UnlockBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
