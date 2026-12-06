// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number of two accounts (spec section 3.13).

use std::fmt;

use pigeon_crypto::{
    error::CryptoError, identity_records::AccountKeys,
    safety_number::SafetyNumber as CryptoSafetyNumber,
};

/// The 60 digits that two users compare to confirm they hold each other's keys.
#[derive(Clone)]
pub struct SafetyNumber(CryptoSafetyNumber);

impl SafetyNumber {
    /// The safety number between the keys of the local account and the remote one.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the library's fingerprint is malformed.
    pub(crate) fn between(local: &AccountKeys, remote: &AccountKeys) -> Result<Self, CryptoError> {
        CryptoSafetyNumber::between(local, remote).map(Self)
    }

    /// The digits, with no separator.
    #[must_use]
    pub fn digits(&self) -> &str {
        self.0.digits()
    }

    /// Whether `typed` (separators ignored) is exactly this number.
    #[must_use]
    pub fn matches_typed(&self, typed: &str) -> bool {
        self.0.matches_typed(typed)
    }
}

impl fmt::Display for SafetyNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl fmt::Debug for SafetyNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
