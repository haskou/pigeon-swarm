// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the byte budgets of `/pigeon/directory/0` (PS-1215, spec 4.5, ADR
//! 0021 section 2.14, holder SL-HOLD-PS1215 P5 and P6): `--directory-read-budget-mib`
//! and `--directory-response-budget-mib`, validated at start-up by
//! [`Config::validate`].
//!
//! The directory has the same two ledgers of bytes in flight as the mailbox
//! (`super::mailbox_budgets`): the **read budget** is reserved for a request
//! after its first byte and before its body is read, the **response budget** is
//! reserved for the answer of a request before its job is spawned. The values
//! are the security-lead picks of spec 4.5 (row "Directory byte budgets"), set
//! under the user's delegation of security values; the ranges are the least that
//! hold one largest message and the most that keeps the bound under a few GiB.

use std::sync::LazyLock;

use clap::{Arg, ArgMatches, value_parser};
use pigeon_net::directory::MAX_DIRECTORY_MESSAGE_BYTES;

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};

/// Bytes in a MiB, the unit of both flags.
const MIB: u64 = 1024 * 1024;

/// The default `--directory-read-budget-mib`: 512 largest directory requests
/// (`MAX_DIRECTORY_MESSAGE_BYTES`, 64 KiB), one for each of the 512 directory
/// streams the default limits admit (128 incoming connections x 4 streams), the
/// mirror of the mailbox read budget.
/// Honest clients send a publish of a few KiB, and a refused request is dropped
/// unanswered, which the SDK returns to its caller as a transport error and does
/// not retry on its own.
pub const DEFAULT_READ_BUDGET_MIB: u32 = 32;
/// Valid `--directory-read-budget-mib`. The least is 1 MiB, which holds one
/// largest request (checked below); the most is 1 GiB.
pub const READ_BUDGET_MIB_RANGE: (u32, u32) = (1, 1024);
/// The default `--directory-response-budget-mib`: 512 largest directory answers
/// (a `FetchRecord` of 64 KiB), the same figure as the read budget. The job
/// classes of the directory (`--max-directory-jobs`) hold far fewer answers at
/// once; the budget is the bound that does not depend on them.
pub const DEFAULT_RESPONSE_BUDGET_MIB: u32 = 32;
/// Valid `--directory-response-budget-mib`. The least is 1 MiB, which holds one
/// largest answer (checked below); the most is 1 GiB.
pub const RESPONSE_BUDGET_MIB_RANGE: (u32, u32) = (1, 1024);
/// What the response budget is divided by to give one source prefix its share:
/// a prefix holds at most an eighth of it, and never less than one largest
/// answer, so one prefix cannot take the budget and another can always be
/// served (holder SL-HOLD-PS1215 P6; the same divisor as the mailbox).
pub const PREFIX_SHARE_DIVISOR: u64 = 8;

// The least of each range holds one largest message.
const _: () = assert!(READ_BUDGET_MIB_RANGE.0 as u64 * MIB >= MAX_DIRECTORY_MESSAGE_BYTES as u64);
const _: () =
    assert!(RESPONSE_BUDGET_MIB_RANGE.0 as u64 * MIB >= MAX_DIRECTORY_MESSAGE_BYTES as u64);

/// The default of a flag as `clap` takes it: text that lives for the whole
/// program. One source of truth: the constants above.
static DEFAULT_READ_BUDGET_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_READ_BUDGET_MIB.to_string());
static DEFAULT_RESPONSE_BUDGET_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_RESPONSE_BUDGET_MIB.to_string());

/// Why a budget is refused at start-up. The text names the flag, so the node
/// can print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryBudgetsError {
    /// A budget is outside its range (0 included).
    #[error("{flag} must be {min} to {max}")]
    OutOfRange {
        /// The flag that is out of range.
        flag: &'static str,
        /// The least valid value.
        min: u32,
        /// The greatest valid value.
        max: u32,
    },
}

/// The validated byte budgets of `/pigeon/directory/0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryBudgets {
    read_bytes: u64,
    response_bytes: u64,
}

impl DirectoryBudgets {
    /// Validates the two budgets, given in MiB.
    ///
    /// # Errors
    /// [`DirectoryBudgetsError`] naming the flag that is out of range.
    pub fn new(read_mib: u32, response_mib: u32) -> Result<Self, DirectoryBudgetsError> {
        Ok(Self {
            read_bytes: in_range(
                "--directory-read-budget-mib",
                read_mib,
                READ_BUDGET_MIB_RANGE,
            )?,
            response_bytes: in_range(
                "--directory-response-budget-mib",
                response_mib,
                RESPONSE_BUDGET_MIB_RANGE,
            )?,
        })
    }

    /// Bytes of requests in flight, from the first byte read to the drop of the
    /// request.
    #[must_use]
    pub const fn read_bytes(&self) -> u64 {
        self.read_bytes
    }

    /// Bytes of answers in flight, from before the job is spawned to the end of
    /// the write.
    #[must_use]
    pub const fn response_bytes(&self) -> u64 {
        self.response_bytes
    }

    /// The most response bytes one source prefix holds at once: an eighth of
    /// the budget (`PREFIX_SHARE_DIVISOR`), not less than one largest answer
    /// and not more than the budget.
    #[must_use]
    pub fn response_prefix_share_bytes(&self) -> u64 {
        prefix_share_of(self.response_bytes)
    }
}

/// The share of one source prefix in a response budget of `response_bytes`. Apart
/// from [`DirectoryBudgets`] so that the floor, which no validated budget
/// reaches (the least, 1 MiB, has an eighth of 128 KiB), is still a tested rule.
pub(super) fn prefix_share_of(response_bytes: u64) -> u64 {
    let largest = u64::try_from(MAX_DIRECTORY_MESSAGE_BYTES).unwrap_or(u64::MAX);
    (response_bytes / PREFIX_SHARE_DIVISOR)
        .max(largest)
        .min(response_bytes)
}

/// `value` MiB as bytes, if it is inside `range`.
fn in_range(
    flag: &'static str,
    value: u32,
    range: (u32, u32),
) -> Result<u64, DirectoryBudgetsError> {
    let (min, max) = range;
    if (min..=max).contains(&value) {
        Ok(u64::from(value) * MIB)
    } else {
        Err(DirectoryBudgetsError::OutOfRange { flag, min, max })
    }
}

/// The raw flags; [`Config::directory_budgets`] validates them.
#[derive(Clone, Debug)]
pub struct DirectoryBudgetArgs {
    /// MiB of `/pigeon/directory/0` requests in flight (spec 4.5): reserved
    /// after the first byte of a request and before its body is read. A request
    /// that does not fit is dropped unanswered. 1 to 1024.
    pub directory_read_budget_mib: u32,

    /// MiB of `/pigeon/directory/0` answers in flight (spec 4.5): reserved
    /// before a request is run and held until its answer is written. A request
    /// that does not fit is dropped unanswered. 1 to 1024.
    pub directory_response_budget_mib: u32,
}

impl DirectoryBudgetArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 2] {
        [
            option(
                id::DIRECTORY_READ_BUDGET_MIB,
                "directory-read-budget-mib",
                "DIRECTORY_READ_BUDGET_MIB",
                "PIGEON_DIRECTORY_READ_BUDGET_MIB",
                "MiB of `/pigeon/directory/0` requests in flight (spec §4.5): reserved after the \
                 first byte of a request, before its body is read. A request that does not fit \
                 is dropped unanswered. 1 to 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_READ_BUDGET_TEXT.as_str()),
            option(
                id::DIRECTORY_RESPONSE_BUDGET_MIB,
                "directory-response-budget-mib",
                "DIRECTORY_RESPONSE_BUDGET_MIB",
                "PIGEON_DIRECTORY_RESPONSE_BUDGET_MIB",
                "MiB of `/pigeon/directory/0` answers in flight (spec §4.5): reserved before a \
                 request is run, held until its answer is written. A request that does not fit \
                 is dropped unanswered. One source prefix holds at most an eighth of it. 1 to \
                 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_RESPONSE_BUDGET_TEXT.as_str()),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            directory_read_budget_mib: required::<u32>(matches, id::DIRECTORY_READ_BUDGET_MIB)?,
            directory_response_budget_mib: required::<u32>(
                matches,
                id::DIRECTORY_RESPONSE_BUDGET_MIB,
            )?,
        })
    }
}

impl Config {
    /// The byte budgets of `/pigeon/directory/0`, validated.
    ///
    /// # Errors
    /// [`DirectoryBudgetsError`] naming the flag that is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn directory_budgets(&self) -> Result<DirectoryBudgets, DirectoryBudgetsError> {
        DirectoryBudgets::new(
            self.directory_budgets.directory_read_budget_mib,
            self.directory_budgets.directory_response_budget_mib,
        )
    }
}
