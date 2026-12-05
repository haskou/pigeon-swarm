// SPDX-License-Identifier: AGPL-3.0-only
//! The validated client configuration of usernames: the reserved names and the
//! clock skew a read tolerates (spec 3.6.3 and 3.6.4). The lists and the range
//! are the protocol's (`pigeon_proto::directory::handle_limits`); a value of the
//! client is checked once, here, and no other code holds a copy of a bound.

use pigeon_crypto::handle::name::{ReservedNames, ReservedNamesError};
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::handle_limits::{
    DEFAULT_MAX_CLOCK_SKEW_SECONDS, DEFAULT_RESERVED_HANDLE_NAMES, MAX_CLOCK_SKEW_SECONDS,
    MIN_CLOCK_SKEW_SECONDS,
};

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
    /// A reserved name is not canonical or is listed twice.
    #[error(transparent)]
    ReservedNames(#[from] ReservedNamesError),
}

/// The reserved names and the clock skew of a client, validated as a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameConfig {
    reserved: ReservedNames,
    max_clock_skew_seconds: u64,
}

impl UsernameConfig {
    /// Validates `reserved_names` and `max_clock_skew_seconds`.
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
        })
    }

    /// The configuration of a client that sets nothing: the seven default reserved
    /// names and the default skew.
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

    /// The skew a read tolerates, in seconds.
    #[must_use]
    pub const fn max_clock_skew_seconds(&self) -> u64 {
        self.max_clock_skew_seconds
    }

    /// The rules the verifier of `pigeon-crypto` applies to a record read.
    #[must_use]
    pub fn rules(&self) -> HandleEntryRules {
        HandleEntryRules::new(self.reserved.clone(), self.max_clock_skew_seconds)
    }
}
