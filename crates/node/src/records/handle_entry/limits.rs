// SPDX-License-Identifier: AGPL-3.0-only
//! The validated limits of the handle store (spec 3.6.4): the slots of the two
//! index keys, the bound of records per account, the clock skew and the
//! reserved names. Every value comes from the node configuration
//! (`crate::config`); this is the one place that checks a value against its
//! range, so no other code holds a copy of a bound.
//!
//! The ranges are the design's: a key holds at least 2 accounts and never more
//! than the protocol's worst case (`MAX_ACCOUNTS_PER_FULL_HANDLE_KEY` and
//! `MAX_ACCOUNTS_PER_NAME_KEY` of `pigeon-proto`), because the page size of a
//! read and the floor of the per-account bound are derived from them; the
//! per-account bound is at least 184 so an honest client is never refused
//! (spec 3.6.4, "Why 184 at least"); the skew range is the protocol's
//! ("Clock skew range").
//!
//! The lifetime of an entry, 90 days, is not a limit of the node: the verifier
//! of `pigeon-crypto` and the retention of the floors both use the protocol
//! value.

use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::handle::name::{ReservedNames, ReservedNamesError};
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;

#[cfg(test)]
use pigeon_proto::directory::handle_limits::{
    DEFAULT_MAX_CLOCK_SKEW_SECONDS, DEFAULT_RESERVED_HANDLE_NAMES,
};
use pigeon_proto::directory::handle_limits::{
    MAX_ACCOUNTS_PER_FULL_HANDLE_KEY, MAX_ACCOUNTS_PER_NAME_KEY, MAX_CLOCK_SKEW_SECONDS,
    MIN_CLOCK_SKEW_SECONDS,
};
use pigeon_proto::handle_entry::MAX_HANDLE_ENTRY_ENCODED;

use crate::flag_range::{OutOfRange, in_range, nonzero_usize};

/// Valid `--max-clock-skew-secs` (spec 3.6.4, "Clock skew range"): the range of
/// the constants that the client configuration reads too.
#[must_use]
pub fn clock_skew_range() -> RangeInclusive<u32> {
    narrow(MIN_CLOCK_SKEW_SECONDS)..=narrow(MAX_CLOCK_SKEW_SECONDS)
}

/// The flag value of a protocol number (a count or a number of seconds): one
/// that does not fit a flag is clamped, which a protocol constant of this size
/// never needs.
fn narrow<T: TryInto<u32>>(value: T) -> u32 {
    value.try_into().unwrap_or(u32::MAX)
}

/// Valid `--max-handle-accounts-per-full-handle-key`: at least 2, so the case of
/// several accounts under one key can happen and be tested; at most
/// `MAX_ACCOUNTS_PER_FULL_HANDLE_KEY`, which one read response holds.
#[must_use]
pub fn full_handle_key_range() -> RangeInclusive<u32> {
    2..=narrow(MAX_ACCOUNTS_PER_FULL_HANDLE_KEY)
}

/// Valid `--max-handle-accounts-per-name-key`: at least 2, so the first account
/// of a name does not hide every other one from a search; at most
/// `MAX_ACCOUNTS_PER_NAME_KEY`.
#[must_use]
pub fn name_key_range() -> RangeInclusive<u32> {
    2..=narrow(MAX_ACCOUNTS_PER_NAME_KEY)
}

/// Valid `--max-handle-records-per-account` (spec 3.6.4, per-account bound).
pub const RECORDS_PER_ACCOUNT_RANGE: RangeInclusive<u32> = 184..=1_024;
/// Valid `--max-handle-share-percent`: 0 would switch handles off, which is the
/// user's choice and not the node's; above 50, cheap handle records could take
/// more room than the identity records the share protects.
pub const SHARE_PERCENT_RANGE: RangeInclusive<u32> = 1..=50;
/// The default `--max-handle-share-percent`: an honest account holds two
/// records per network, about a third of its identity records.
pub const DEFAULT_SHARE_PERCENT: u32 = 25;
/// The default `--max-handle-records-per-account`: 184 plus four names of
/// margin (spec 3.6.4).
pub const DEFAULT_RECORDS_PER_ACCOUNT: u32 = 192;

const SKEW_FLAG: &str = "--max-clock-skew-secs";
const FULL_HANDLE_FLAG: &str = "--max-handle-accounts-per-full-handle-key";
const NAME_FLAG: &str = "--max-handle-accounts-per-name-key";
const PER_ACCOUNT_FLAG: &str = "--max-handle-records-per-account";
const SHARE_FLAG: &str = "--max-handle-share-percent";

/// Why the handle configuration is refused at start-up. Names a flag or a
/// position of the list, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HandleConfigError {
    /// A value is zero or outside its range.
    #[error("{flag} must be between {min} and {max}")]
    OutOfRange {
        /// The flag of the offending value.
        flag: &'static str,
        /// Lowest valid value.
        min: u32,
        /// Highest valid value.
        max: u32,
    },
    /// A reserved name is not canonical or is listed twice.
    #[error("--reserved-handle-name is not a list of canonical usernames")]
    ReservedNames(#[from] ReservedNamesError),
    /// The share in bytes is below what one account may hold: one honest account
    /// that renames could fill it alone.
    #[error("--max-handle-share-percent of --max-total-bytes is below the room of one account")]
    ShareBelowAccountFloor,
}

impl From<OutOfRange> for HandleConfigError {
    fn from(refused: OutOfRange) -> Self {
        Self::OutOfRange {
            flag: refused.flag,
            min: refused.min,
            max: refused.max,
        }
    }
}

/// The counts that bound what the store holds. Every number is at least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleStoreLimits {
    full_handle_key_accounts: NonZeroUsize,
    name_key_accounts: NonZeroUsize,
    records_per_account: NonZeroUsize,
    share_bytes: u64,
}

impl HandleStoreLimits {
    /// Accounts under one key of the index `kind`: what the node answers in
    /// `key_capacity` and what its `KeyFull` refusal counts against.
    #[must_use]
    pub const fn accounts_per_key(&self, kind: IndexKind) -> NonZeroUsize {
        match kind {
            IndexKind::FullHandle => self.full_handle_key_accounts,
            IndexKind::Name => self.name_key_accounts,
        }
    }

    /// Records of one account in one network on this node.
    #[must_use]
    pub const fn records_per_account(&self) -> NonZeroUsize {
        self.records_per_account
    }

    /// Encoded bytes that all the live handle records of one network may take.
    #[must_use]
    pub const fn share_bytes(&self) -> u64 {
        self.share_bytes
    }
}

/// The handle configuration of a node, validated as a set: the limits and the
/// rules of the refusal order (reserved names, clock skew).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleConfig {
    limits: HandleStoreLimits,
    rules: HandleEntryRules,
    max_clock_skew_seconds: u64,
}

/// The five numbers of the handle flags, as given and not yet checked. Named
/// fields, so two counts cannot be swapped without the compiler noticing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleSettings {
    /// `--max-clock-skew-secs`, in the range of [`clock_skew_range`].
    pub max_clock_skew_secs: u32,
    /// `--max-handle-accounts-per-full-handle-key`, in [`full_handle_key_range`].
    pub full_handle_key_accounts: u32,
    /// `--max-handle-accounts-per-name-key`, in [`name_key_range`].
    pub name_key_accounts: u32,
    /// `--max-handle-records-per-account`, in [`RECORDS_PER_ACCOUNT_RANGE`].
    pub records_per_account: u32,
    /// `--max-handle-share-percent`, in [`SHARE_PERCENT_RANGE`].
    pub share_percent: u32,
}

impl HandleConfig {
    /// Validates the five numbers and the reserved names.
    ///
    /// # Errors
    /// [`HandleConfigError`] naming the flag that is out of range, or the
    /// reserved list that is not a list of canonical, distinct names.
    pub fn new<I>(
        settings: HandleSettings,
        network_quota_bytes: u64,
        reserved_names: I,
    ) -> Result<Self, HandleConfigError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let HandleSettings {
            max_clock_skew_secs,
            full_handle_key_accounts,
            name_key_accounts,
            records_per_account,
            share_percent,
        } = settings;
        let skew = in_range(SKEW_FLAG, max_clock_skew_secs, &clock_skew_range())?;
        let limits = HandleStoreLimits {
            full_handle_key_accounts: nonzero_usize(
                FULL_HANDLE_FLAG,
                full_handle_key_accounts,
                &full_handle_key_range(),
            )?,
            name_key_accounts: nonzero_usize(NAME_FLAG, name_key_accounts, &name_key_range())?,
            records_per_account: nonzero_usize(
                PER_ACCOUNT_FLAG,
                records_per_account,
                &RECORDS_PER_ACCOUNT_RANGE,
            )?,
            share_bytes: 0,
        };
        let share_percent = in_range(SHARE_FLAG, share_percent, &SHARE_PERCENT_RANGE)?;
        let share_bytes =
            u64::try_from(u128::from(network_quota_bytes) * u128::from(share_percent) / 100)
                .unwrap_or(u64::MAX);
        let floor = u64::from(records_per_account) * MAX_HANDLE_ENTRY_ENCODED as u64;
        if share_bytes < floor {
            return Err(HandleConfigError::ShareBelowAccountFloor);
        }
        let limits = HandleStoreLimits {
            share_bytes,
            ..limits
        };
        let reserved = ReservedNames::new(reserved_names)?;
        Ok(Self {
            limits,
            rules: HandleEntryRules::new(reserved, u64::from(skew)),
            max_clock_skew_seconds: u64::from(skew),
        })
    }

    /// The configuration of a node that sets no flag: the numbers of the design
    /// and the default list of reserved names. Tests only: a node builds its
    /// configuration from its flags ([`crate::config::HandleArgs`]).
    ///
    /// # Errors
    /// [`HandleConfigError`] only if a default were out of its range, which a
    /// test rules out.
    #[cfg(test)]
    pub fn standard() -> Result<Self, HandleConfigError> {
        Self::new(
            HandleSettings {
                max_clock_skew_secs: narrow(DEFAULT_MAX_CLOCK_SKEW_SECONDS),
                full_handle_key_accounts: narrow(MAX_ACCOUNTS_PER_FULL_HANDLE_KEY),
                name_key_accounts: narrow(MAX_ACCOUNTS_PER_NAME_KEY),
                records_per_account: DEFAULT_RECORDS_PER_ACCOUNT,
                share_percent: DEFAULT_SHARE_PERCENT,
            },
            crate::config::DEFAULT_MAX_TOTAL_BYTES,
            DEFAULT_RESERVED_HANDLE_NAMES,
        )
    }

    /// The counts of the store.
    #[must_use]
    pub const fn limits(&self) -> &HandleStoreLimits {
        &self.limits
    }

    /// The rules of the refusal order that need the configuration: the reserved
    /// names and the clock skew (ADR 0030 section 2.1, steps 1 and 2).
    #[must_use]
    pub const fn rules(&self) -> &HandleEntryRules {
        &self.rules
    }

    /// The clock skew, in seconds.
    #[must_use]
    pub const fn max_clock_skew_seconds(&self) -> u64 {
        self.max_clock_skew_seconds
    }
}

#[cfg(test)]
mod tests;
