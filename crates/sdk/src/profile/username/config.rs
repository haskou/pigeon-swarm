// SPDX-License-Identifier: AGPL-3.0-only
//! The validated client configuration of usernames: the reserved names, the
//! clock skew a read tolerates (spec 3.6.3 and 3.6.4) and the age at which an
//! entry is renewed (spec 3.6.5). The lists and the skew range are the
//! protocol's (`pigeon_proto::directory::handle_limits`); a value of the
//! client is checked once, here, and no other code holds a copy of a bound.

use pigeon_crypto::handle::name::{ReservedNames, ReservedNamesError};
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::handle_limits::{
    DEFAULT_MAX_CLOCK_SKEW_SECONDS, DEFAULT_RESERVED_HANDLE_NAMES, MAX_CLOCK_SKEW_SECONDS,
    MIN_CLOCK_SKEW_SECONDS,
};
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, SECONDS_PER_DAY};

use crate::{linking_code::CheckCode, name_key::NameKey};

/// The age, in days, at which an entry is renewed when the client sets nothing.
pub const DEFAULT_RENEW_AFTER_DAYS: u64 = 60;
/// The lowest `renew_after_days`: a renewal more often than every 30 days only costs
/// versions and signatures.
pub const MIN_RENEW_AFTER_DAYS: u64 = 30;
/// The highest `renew_after_days`: 10 days before the 90-day expiry, which holds the
/// largest skew (one hour) and a device that is offline for some days
/// (ADR 0030 section 3, renewal).
pub const MAX_RENEW_AFTER_DAYS: u64 = 80;

// An entry renewed at the highest age, read with the largest skew, still lies inside the lifetime
// of the entry it replaces; the defaults lie inside the range.
const _: () = assert!(
    MAX_RENEW_AFTER_DAYS * SECONDS_PER_DAY + MAX_CLOCK_SKEW_SECONDS < HANDLE_ENTRY_LIFETIME_SECONDS
);
const _: () = assert!(MIN_RENEW_AFTER_DAYS <= DEFAULT_RENEW_AFTER_DAYS);
const _: () = assert!(DEFAULT_RENEW_AFTER_DAYS <= MAX_RENEW_AFTER_DAYS);

/// Why a client configuration of usernames was refused. Names the value, never
/// holds a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UsernameConfigError {
    /// The clock skew is outside 60 to 3600 seconds.
    #[error(
        "the clock skew must be between {MIN_CLOCK_SKEW_SECONDS} and {MAX_CLOCK_SKEW_SECONDS} seconds"
    )]
    SkewOutOfRange,
    /// The renewal age is outside 30 to 80 days.
    #[error(
        "the renewal age must be between {MIN_RENEW_AFTER_DAYS} and {MAX_RENEW_AFTER_DAYS} days"
    )]
    RenewAfterOutOfRange,
    /// A reserved name is not canonical or is listed twice.
    #[error(transparent)]
    ReservedNames(#[from] ReservedNamesError),
}

/// The reserved names, the clock skew and the renewal age of a client, validated as a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameConfig {
    reserved: ReservedNames,
    max_clock_skew_seconds: u64,
    renew_after_days: u64,
}

impl UsernameConfig {
    /// Validates `reserved_names` and `max_clock_skew_seconds`; the renewal age is
    /// 60 days until [`UsernameConfig::with_renew_after_days`] sets it.
    ///
    /// # Errors
    /// [`UsernameConfigError`] for a skew outside its range or a list that is not
    /// canonical, distinct names.
    pub fn new<I>(
        reserved_names: I,
        max_clock_skew_seconds: u64,
    ) -> Result<Self, UsernameConfigError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        if !(MIN_CLOCK_SKEW_SECONDS..=MAX_CLOCK_SKEW_SECONDS).contains(&max_clock_skew_seconds) {
            return Err(UsernameConfigError::SkewOutOfRange);
        }
        Ok(Self {
            reserved: ReservedNames::new(reserved_names)?,
            max_clock_skew_seconds,
            renew_after_days: DEFAULT_RENEW_AFTER_DAYS,
        })
    }

    /// The same configuration with the renewal age set to `renew_after_days`.
    ///
    /// # Errors
    /// [`UsernameConfigError::RenewAfterOutOfRange`] outside 30 to 80 days.
    pub fn with_renew_after_days(self, renew_after_days: u64) -> Result<Self, UsernameConfigError> {
        if !(MIN_RENEW_AFTER_DAYS..=MAX_RENEW_AFTER_DAYS).contains(&renew_after_days) {
            return Err(UsernameConfigError::RenewAfterOutOfRange);
        }
        Ok(Self {
            renew_after_days,
            ..self
        })
    }

    /// The configuration of a client that sets nothing: the seven default reserved
    /// names, the default skew and the default renewal age.
    ///
    /// # Errors
    /// [`UsernameConfigError`] only if a default were invalid, which a test rules
    /// out.
    pub fn standard() -> Result<Self, UsernameConfigError> {
        Self::new(
            DEFAULT_RESERVED_HANDLE_NAMES,
            DEFAULT_MAX_CLOCK_SKEW_SECONDS,
        )
    }

    /// The reserved names.
    #[must_use]
    pub const fn reserved(&self) -> &ReservedNames {
        &self.reserved
    }

    /// Whether `shown_name`, a name that an account chose for itself, looks like a reserved name.
    /// `account_number` is the number of that account.
    ///
    /// It is a warning for a person and refuses nothing: what a node or a publication refuses is
    /// the exact name, by [`ReservedNames::check`]. `false` never means that an account is
    /// official: "Pigeon Support" and "Support Team" are not found.
    ///
    /// Two names look alike when their [`NameKey`]s share a text for a warning. All the keys here
    /// are made with the one number, so "Support K7QW" is found when the number of the account
    /// starts with K7QW. Letters that start the number of another account are part of the name.
    #[must_use]
    pub fn imitates_reserved_name(&self, shown_name: &str, account_number: &CheckCode) -> bool {
        let key_of = |name| NameKey::of(name, std::slice::from_ref(account_number));
        let shown = key_of(shown_name);
        self.reserved.names().map(key_of).any(|reserved| {
            let texts = reserved.for_warning();
            shown.for_warning().iter().any(|text| texts.contains(text))
        })
    }

    /// The skew a read tolerates, in seconds.
    #[must_use]
    pub const fn max_clock_skew_seconds(&self) -> u64 {
        self.max_clock_skew_seconds
    }

    /// The age, in days, at which the oldest entry a node holds is renewed.
    #[must_use]
    pub const fn renew_after_days(&self) -> u64 {
        self.renew_after_days
    }

    /// The rules the verifier of `pigeon-crypto` applies to a record read.
    #[must_use]
    pub fn rules(&self) -> HandleEntryRules {
        HandleEntryRules::new(self.reserved.clone(), self.max_clock_skew_seconds)
    }
}

#[cfg(test)]
mod tests;
