// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the handle store (spec 3.6.4): `--max-clock-skew-secs`,
//! `--max-handle-accounts-per-full-handle-key`,
//! `--max-handle-accounts-per-name-key`, `--max-handle-records-per-account`,
//! `--max-handle-share-percent` and `--reserved-handle-name`, validated as a set at start-up. The ranges, the
//! check and the meaning of each value are in
//! [`crate::records::handle_entry::limits`]; the defaults are the numbers of the
//! design, so a node that sets none keeps the design's bounds.

use std::sync::LazyLock;

use clap::{Arg, ArgAction, ArgMatches, value_parser};
use pigeon_proto::directory::handle_limits::{
    DEFAULT_MAX_CLOCK_SKEW_SECONDS, DEFAULT_RESERVED_HANDLE_NAMES,
    MAX_ACCOUNTS_PER_FULL_HANDLE_KEY, MAX_ACCOUNTS_PER_NAME_KEY,
};

use super::{
    builder::{ExtractError, option, repeated, required},
    id,
};
use crate::records::handle_entry::{
    DEFAULT_RECORDS_PER_ACCOUNT, DEFAULT_SHARE_PERCENT, HandleConfig, HandleConfigError,
};

/// The defaults as `clap` takes them: text that lives for the whole program.
static DEFAULT_SKEW_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_MAX_CLOCK_SKEW_SECONDS.to_string());
static DEFAULT_FULL_HANDLE_TEXT: LazyLock<String> =
    LazyLock::new(|| MAX_ACCOUNTS_PER_FULL_HANDLE_KEY.to_string());
static DEFAULT_NAME_TEXT: LazyLock<String> =
    LazyLock::new(|| MAX_ACCOUNTS_PER_NAME_KEY.to_string());
static DEFAULT_PER_ACCOUNT_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_RECORDS_PER_ACCOUNT.to_string());
static DEFAULT_SHARE_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_SHARE_PERCENT.to_string());

/// The raw flags; [`HandleArgs::config`] validates them.
#[derive(Clone, Debug)]
pub struct HandleArgs {
    /// Most seconds that the `published_at` of a handle entry may be ahead of
    /// the node's clock (spec 3.6.4, "Clock skew range"). 60 to 3600. Default
    /// 300.
    pub max_clock_skew_secs: u32,

    /// Most accounts under one full-handle key. 2 to 8. Default 8.
    pub max_handle_accounts_per_full_handle_key: u32,

    /// Most accounts under one name key. 2 to 32. Default 32.
    pub max_handle_accounts_per_name_key: u32,

    /// Most handle records, entries and withdrawals, that one account holds in
    /// one network on this node. 184 to 1024. Default 192.
    pub max_handle_records_per_account: u32,

    /// The whole percent of `--max-total-bytes` that the handle records of one
    /// network may take together (spec 3.6.4, "The value of the share"). 1 to
    /// 50. Default 25.
    pub max_handle_share_percent: u32,

    /// A username that no handle entry may use (repeatable, or comma-separated
    /// in the env var). Giving any replaces the default list: pigeon, admin,
    /// administrator, support, system, security, root.
    pub reserved_handle_names: Vec<String>,
}

impl HandleArgs {
    /// The arguments of these flags.
    pub(super) fn arguments() -> [Arg; 6] {
        [
            option(
                id::MAX_CLOCK_SKEW_SECS,
                "max-clock-skew-secs",
                "MAX_CLOCK_SKEW_SECS",
                "PIGEON_MAX_CLOCK_SKEW_SECS",
                "Most seconds that the `published_at` of a handle entry may be ahead of the \
                 node's clock (spec §3.6.4, clock skew range). 60 to 3600",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_SKEW_TEXT.as_str()),
            option(
                id::MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY,
                "max-handle-accounts-per-full-handle-key",
                "MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY",
                "PIGEON_MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY",
                "Most accounts under one full-handle key (spec §3.6.4). An account over it is \
                 refused and none is evicted. 2 to 8",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_FULL_HANDLE_TEXT.as_str()),
            option(
                id::MAX_HANDLE_ACCOUNTS_PER_NAME_KEY,
                "max-handle-accounts-per-name-key",
                "MAX_HANDLE_ACCOUNTS_PER_NAME_KEY",
                "PIGEON_MAX_HANDLE_ACCOUNTS_PER_NAME_KEY",
                "Most accounts under one name key (spec §3.6.4). An account over it is refused \
                 and none is evicted. 2 to 32",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_NAME_TEXT.as_str()),
            option(
                id::MAX_HANDLE_RECORDS_PER_ACCOUNT,
                "max-handle-records-per-account",
                "MAX_HANDLE_RECORDS_PER_ACCOUNT",
                "PIGEON_MAX_HANDLE_RECORDS_PER_ACCOUNT",
                "Most handle records, entries and withdrawals, that one account holds in one \
                 network on this node (spec §3.6.4). A record under a new key over it is refused \
                 and none is evicted. 184 to 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_PER_ACCOUNT_TEXT.as_str()),
            option(
                id::MAX_HANDLE_SHARE_PERCENT,
                "max-handle-share-percent",
                "MAX_HANDLE_SHARE_PERCENT",
                "PIGEON_MAX_HANDLE_SHARE_PERCENT",
                "Whole percent of --max-total-bytes that the handle records of one network may \
                 take together, withdrawals included (spec §3.6.4). A record under a new key \
                 over it is refused and none is evicted. 1 to 50; the share must hold at least \
                 --max-handle-records-per-account records of 7646 bytes",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_SHARE_TEXT.as_str()),
            option(
                id::RESERVED_HANDLE_NAMES,
                "reserved-handle-name",
                "RESERVED_HANDLE_NAMES",
                "PIGEON_RESERVED_HANDLE_NAMES",
                "A username that no handle entry may use (spec §3.6.3; repeatable, or \
                 comma-separated in the env var). Giving any replaces the default list: pigeon, \
                 admin, administrator, support, system, security, root",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(String))
            .default_values(DEFAULT_RESERVED_HANDLE_NAMES),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            max_clock_skew_secs: required::<u32>(matches, id::MAX_CLOCK_SKEW_SECS)?,
            max_handle_accounts_per_full_handle_key: required::<u32>(
                matches,
                id::MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY,
            )?,
            max_handle_accounts_per_name_key: required::<u32>(
                matches,
                id::MAX_HANDLE_ACCOUNTS_PER_NAME_KEY,
            )?,
            max_handle_records_per_account: required::<u32>(
                matches,
                id::MAX_HANDLE_RECORDS_PER_ACCOUNT,
            )?,
            max_handle_share_percent: required::<u32>(matches, id::MAX_HANDLE_SHARE_PERCENT)?,
            reserved_handle_names: repeated::<String>(matches, id::RESERVED_HANDLE_NAMES)?,
        })
    }

    /// The configuration of the handle store, validated as a set.
    ///
    /// # Errors
    /// [`HandleConfigError`] naming the flag that is out of range, a share
    /// below the floor of one account, or the reserved list that is not
    /// canonical. `network_quota_bytes` is `--max-total-bytes`.
    pub fn config(&self, network_quota_bytes: u64) -> Result<HandleConfig, HandleConfigError> {
        HandleConfig::new(
            self.max_clock_skew_secs,
            self.max_handle_accounts_per_full_handle_key,
            self.max_handle_accounts_per_name_key,
            self.max_handle_records_per_account,
            self.max_handle_share_percent,
            network_quota_bytes,
            &self.reserved_handle_names,
        )
    }
}
