// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the byte budgets of `/pigeon/mailbox/1` (PS-596, spec 4.5, ADR
//! 0021 section 2.14, holder SL-HOLD-PS596 H3): `--mailbox-read-budget-mib` and
//! `--mailbox-response-budget-mib`, validated at start-up by
//! [`Config::validate`].
//!
//! Two budgets of bytes in flight bound the memory that requests and answers
//! hold (`crate::node::mailbox_jobs`, `pigeon_net::mailbox_v1`): the **read
//! budget** is reserved for a request after its first byte and before its body
//! is read, the **response budget** is reserved for the answer of a request
//! before its job is spawned. The values are the security-lead picks of spec 4.5
//! (row "Mailbox byte budgets"), set under the user's delegation of security
//! values; the ranges are the least that hold one largest message and the most
//! that keeps the bound under a few GiB.

use std::sync::LazyLock;

use clap::{Arg, ArgMatches, value_parser};
use pigeon_proto::mailbox_v1::limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};

/// Bytes in a MiB, the unit of both flags.
const MIB: u64 = 1024 * 1024;

/// The default `--mailbox-read-budget-mib`: about one largest request for each
/// of the 512 mailbox streams the default limits admit (128 incoming
/// connections x 4 streams; 512 x `MAX_REQUEST_BYTES` is 128.08 MiB, so 511
/// full-size requests fit and the 512th at the same instant does not). Honest clients send far less than the
/// largest request at the same instant, and a refused one is answered
/// `INTERNAL`, which the SDK returns to its caller (it does not retry on its
/// own).
pub const DEFAULT_READ_BUDGET_MIB: u32 = 128;
/// Valid `--mailbox-read-budget-mib`. The least is 1 MiB, which holds one
/// largest request (checked below); the most is 1 GiB.
pub const READ_BUDGET_MIB_RANGE: (u32, u32) = (1, 1024);
/// The default `--mailbox-response-budget-mib`: 128 answers of the largest size
/// (a `Get` of 1 MiB of blobs), as many as the read class and the write class
/// can hold at once at their defaults (32 jobs each, 64 of them with an answer
/// of that size at most).
pub const DEFAULT_RESPONSE_BUDGET_MIB: u32 = 128;
/// Valid `--mailbox-response-budget-mib`. The least is 2 MiB, which holds one
/// largest answer (`MAX_RESPONSE_BYTES` is a little over 1 MiB, checked
/// below); the most is 1 GiB.
pub const RESPONSE_BUDGET_MIB_RANGE: (u32, u32) = (2, 1024);
/// What the response budget is divided by to give one source prefix its share:
/// a prefix holds at most an eighth of it, and never less than one largest
/// answer, so one prefix cannot take the budget and another can always be
/// served.
pub const PREFIX_SHARE_DIVISOR: u64 = 8;

// The least of each range holds one largest message, and the response range
// starts above 1 MiB because the largest answer is a little over it.
const _: () = assert!(READ_BUDGET_MIB_RANGE.0 as u64 * MIB >= MAX_REQUEST_BYTES as u64);
const _: () = assert!(RESPONSE_BUDGET_MIB_RANGE.0 as u64 * MIB >= MAX_RESPONSE_BYTES as u64);
const _: () = assert!(MIB < MAX_RESPONSE_BYTES as u64);

/// The default of a flag as `clap` takes it: text that lives for the whole
/// program. One source of truth: the constants above.
static DEFAULT_READ_BUDGET_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_READ_BUDGET_MIB.to_string());
static DEFAULT_RESPONSE_BUDGET_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_RESPONSE_BUDGET_MIB.to_string());

/// Why a budget is refused at start-up. The text names the flag, so the node
/// can print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailboxBudgetsError {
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

/// The validated byte budgets of `/pigeon/mailbox/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxBudgets {
    read_bytes: u64,
    response_bytes: u64,
}

impl MailboxBudgets {
    /// Validates the two budgets, given in MiB.
    ///
    /// # Errors
    /// [`MailboxBudgetsError`] naming the flag that is out of range.
    pub fn new(read_mib: u32, response_mib: u32) -> Result<Self, MailboxBudgetsError> {
        Ok(Self {
            read_bytes: in_range("--mailbox-read-budget-mib", read_mib, READ_BUDGET_MIB_RANGE)?,
            response_bytes: in_range(
                "--mailbox-response-budget-mib",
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
        let largest = u64::try_from(MAX_RESPONSE_BYTES).unwrap_or(u64::MAX);
        (self.response_bytes / PREFIX_SHARE_DIVISOR)
            .max(largest)
            .min(self.response_bytes)
    }
}

/// `value` MiB as bytes, if it is inside `range`.
fn in_range(flag: &'static str, value: u32, range: (u32, u32)) -> Result<u64, MailboxBudgetsError> {
    let (min, max) = range;
    if (min..=max).contains(&value) {
        Ok(u64::from(value) * MIB)
    } else {
        Err(MailboxBudgetsError::OutOfRange { flag, min, max })
    }
}

/// The raw flags; [`Config::mailbox_budgets`] validates them.
#[derive(Clone, Debug)]
pub struct MailboxBudgetArgs {
    /// MiB of requests in flight on `/pigeon/mailbox/1` (spec 4.5): reserved
    /// after the first byte of a request and before its body is read. A request
    /// that does not fit is answered `INTERNAL`. 1 to 1024.
    pub mailbox_read_budget_mib: u32,

    /// MiB of answers in flight on `/pigeon/mailbox/1` (spec 4.5): reserved
    /// before a request is run and held until its answer is written. A request
    /// that does not fit is answered `INTERNAL`. 2 to 1024.
    pub mailbox_response_budget_mib: u32,
}

impl MailboxBudgetArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 2] {
        [
            option(
                id::MAILBOX_READ_BUDGET_MIB,
                "mailbox-read-budget-mib",
                "MAILBOX_READ_BUDGET_MIB",
                "PIGEON_MAILBOX_READ_BUDGET_MIB",
                "MiB of `/pigeon/mailbox/1` requests in flight (spec §4.5): reserved after the \
                 first byte of a request, before its body is read. A request that does not fit \
                 is answered `INTERNAL`. 1 to 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_READ_BUDGET_TEXT.as_str()),
            option(
                id::MAILBOX_RESPONSE_BUDGET_MIB,
                "mailbox-response-budget-mib",
                "MAILBOX_RESPONSE_BUDGET_MIB",
                "PIGEON_MAILBOX_RESPONSE_BUDGET_MIB",
                "MiB of `/pigeon/mailbox/1` answers in flight (spec §4.5): reserved before a \
                 request is run, held until its answer is written. A request that does not fit \
                 is answered `INTERNAL`. One source prefix holds at most an eighth of it. 2 to \
                 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_RESPONSE_BUDGET_TEXT.as_str()),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            mailbox_read_budget_mib: required::<u32>(matches, id::MAILBOX_READ_BUDGET_MIB)?,
            mailbox_response_budget_mib: required::<u32>(matches, id::MAILBOX_RESPONSE_BUDGET_MIB)?,
        })
    }
}

impl Config {
    /// The byte budgets of `/pigeon/mailbox/1`, validated.
    ///
    /// # Errors
    /// [`MailboxBudgetsError`] naming the flag that is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn mailbox_budgets(&self) -> Result<MailboxBudgets, MailboxBudgetsError> {
        MailboxBudgets::new(
            self.mailbox_budgets.mailbox_read_budget_mib,
            self.mailbox_budgets.mailbox_response_budget_mib,
        )
    }
}
