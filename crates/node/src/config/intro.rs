// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the intro queues (ADR 0021 section 2.7, card PS-499):
//! `--intro-budget-bytes`, `--intro-linking-reserve-bytes`, `--intro-expiry-days`
//! `--intro-expiry-sweep-secs`, `--intro-prefix-queue-divisor` and the five
//! rates of the intro limiter, validated together with `--max-total-bytes` and
//! `--max-blobs-per-mailbox` at start-up.
//!
//! Without `--intro-budget-bytes` the budget is 1/16 of `--max-total-bytes`; a
//! quota under 256 MiB gives a budget under the 16 MiB floor, and the node
//! refuses to start until the operator sets the budget.

use clap::{Arg, ArgMatches, value_parser};

use super::{
    builder::{ExtractError, option, optional, required},
    id,
    linking::LinkingArgs,
};
use crate::intro::{
    IntroLimits, IntroLimitsError, IntroSettings,
    sweep::{ExpirySweepInterval, SweepIntervalError},
};

/// The raw flags; [`IntroArgs::limits`] validates them.
#[derive(Clone, Debug)]
pub struct IntroArgs {
    /// Bytes of the intro storage budget, separate from the mailbox quota
    /// (user decision 2026-10-24, Q6). At least 16 MiB. Default: 1/16 of
    /// `--max-total-bytes`.
    pub intro_budget_bytes: Option<u64>,

    /// Bytes of the intro budget reserved for temporary linking queues (user
    /// decision 2026-10-24, Q10). At least 1 MiB. Default: 1/16 of the intro
    /// budget.
    pub intro_linking_reserve_bytes: Option<u64>,

    /// Days after which an unread intro blob is deleted (user decision
    /// 2026-10-24, Q9). 1 to 30.
    pub intro_expiry_days: u32,

    /// Seconds between two sweeps that delete the expired intro blobs and give
    /// their budget back (PS-515). 60 to 86400. An expired blob is never served
    /// whether or not a sweep ran; the sweep only frees the space of queues that
    /// nobody writes to or reads.
    pub intro_expiry_sweep_secs: u64,

    /// Intro tickets one requester (source prefix) may take per hour for one
    /// device (user decision 2026-10-24, Q1). 1 to 60.
    pub intro_requester_per_hour: u32,

    /// Intro tickets one requester may take for one device at once after being
    /// idle (Q1). 1 to 20, at most `--intro-requester-per-hour`.
    pub intro_requester_burst: u32,

    /// Intro tickets issued per hour for one device, over all requesters (Q1).
    /// 1 to 1000, at least `--intro-requester-per-hour`.
    pub intro_target_per_hour: u32,

    /// Intro tickets one source prefix may take per hour over all devices
    /// (user decision 2026-10-24, Q7). 1 to 1000.
    pub intro_prefix_per_hour: u32,

    /// Intro tickets one source prefix may take over all devices at once after
    /// being idle (Q7). 1 to 100, at most `--intro-prefix-per-hour`.
    pub intro_prefix_burst: u32,

    /// One source prefix may hold at most `1 / divisor` of a queue's byte cap
    /// and of its blob cap in one intro queue, so one prefix cannot fill a
    /// queue (user decision 2026-10-30). At least 2; the queue cap divided by
    /// it must stay at least 256 KiB, and `--max-blobs-per-mailbox` at least
    /// the divisor.
    pub intro_prefix_queue_divisor: u32,

    /// The publish rate of the temporary linking bundles (PS-616); nested here
    /// so the settings of the intro queues stay in one place.
    pub linking: LinkingArgs,
}

impl IntroArgs {
    /// The arguments of these flags, then those of the linking publish rate
    /// nested here, in the order of the help.
    pub(super) fn arguments() -> Vec<Arg> {
        let mut arguments = Self::storage_arguments();
        arguments.extend(Self::limiter_arguments());
        arguments.extend(LinkingArgs::arguments());
        arguments
    }

    /// The budget, the reserve, the expiry and the sweep.
    fn storage_arguments() -> Vec<Arg> {
        vec![
            option(
                id::INTRO_BUDGET_BYTES,
                "intro-budget-bytes",
                "INTRO_BUDGET_BYTES",
                "PIGEON_INTRO_BUDGET_BYTES",
                "Bytes of the intro storage budget, separate from the mailbox quota (user decision \
             2026-10-24, Q6). At least 16 MiB. Default: 1/16 of `--max-total-bytes`",
            )
            .value_parser(value_parser!(u64)),
            option(
                id::INTRO_LINKING_RESERVE_BYTES,
                "intro-linking-reserve-bytes",
                "INTRO_LINKING_RESERVE_BYTES",
                "PIGEON_INTRO_LINKING_RESERVE_BYTES",
                "Bytes of the intro budget reserved for temporary linking queues (user decision \
             2026-10-24, Q10). At least 1 MiB. Default: 1/16 of the intro budget",
            )
            .value_parser(value_parser!(u64)),
            option(
                id::INTRO_EXPIRY_DAYS,
                "intro-expiry-days",
                "INTRO_EXPIRY_DAYS",
                "PIGEON_INTRO_EXPIRY_DAYS",
                "Days after which an unread intro blob is deleted (user decision 2026-10-24, Q9). \
             1 to 30",
            )
            .value_parser(value_parser!(u32))
            .default_value("30"),
            option(
                id::INTRO_EXPIRY_SWEEP_SECS,
                "intro-expiry-sweep-secs",
                "INTRO_EXPIRY_SWEEP_SECS",
                "PIGEON_INTRO_EXPIRY_SWEEP_SECS",
                "Seconds between two sweeps that delete the expired intro blobs and give their \
             budget back (PS-515). 60 to 86400. An expired blob is never served whether or not \
             a sweep ran; the sweep only frees the space of queues that nobody writes to or \
             reads",
            )
            .value_parser(value_parser!(u64))
            .default_value("3600"),
        ]
    }

    /// The five rates of the intro limiter and the divisor of the sub-cap of a
    /// prefix in one queue.
    fn limiter_arguments() -> Vec<Arg> {
        vec![
            option(
                id::INTRO_REQUESTER_PER_HOUR,
                "intro-requester-per-hour",
                "INTRO_REQUESTER_PER_HOUR",
                "PIGEON_INTRO_REQUESTER_PER_HOUR",
                "Intro tickets one requester (source prefix) may take per hour for one device \
             (user decision 2026-10-24, Q1). 1 to 60",
            )
            .value_parser(value_parser!(u32))
            .default_value("10"),
            option(
                id::INTRO_REQUESTER_BURST,
                "intro-requester-burst",
                "INTRO_REQUESTER_BURST",
                "PIGEON_INTRO_REQUESTER_BURST",
                "Intro tickets one requester may take for one device at once after being idle \
             (Q1). 1 to 20, at most `--intro-requester-per-hour`",
            )
            .value_parser(value_parser!(u32))
            .default_value("5"),
            option(
                id::INTRO_TARGET_PER_HOUR,
                "intro-target-per-hour",
                "INTRO_TARGET_PER_HOUR",
                "PIGEON_INTRO_TARGET_PER_HOUR",
                "Intro tickets issued per hour for one device, over all requesters (Q1). 1 to \
             1000, at least `--intro-requester-per-hour`",
            )
            .value_parser(value_parser!(u32))
            .default_value("200"),
            option(
                id::INTRO_PREFIX_PER_HOUR,
                "intro-prefix-per-hour",
                "INTRO_PREFIX_PER_HOUR",
                "PIGEON_INTRO_PREFIX_PER_HOUR",
                "Intro tickets one source prefix may take per hour over all devices (user decision \
             2026-10-24, Q7). 1 to 1000",
            )
            .value_parser(value_parser!(u32))
            .default_value("100"),
            option(
                id::INTRO_PREFIX_BURST,
                "intro-prefix-burst",
                "INTRO_PREFIX_BURST",
                "PIGEON_INTRO_PREFIX_BURST",
                "Intro tickets one source prefix may take over all devices at once after being \
             idle (Q7). 1 to 100, at most `--intro-prefix-per-hour`",
            )
            .value_parser(value_parser!(u32))
            .default_value("20"),
            option(
                id::INTRO_PREFIX_QUEUE_DIVISOR,
                "intro-prefix-queue-divisor",
                "INTRO_PREFIX_QUEUE_DIVISOR",
                "PIGEON_INTRO_PREFIX_QUEUE_DIVISOR",
                "One source prefix may hold at most `1 / divisor` of a queue's byte cap and of its \
             blob cap in one intro queue, so one prefix cannot fill a queue (user decision \
             2026-10-30). At least 2; the queue cap divided by it must stay at least 256 KiB, \
             and `--max-blobs-per-mailbox` at least the divisor",
            )
            .value_parser(value_parser!(u32))
            // The literal of `DEFAULT_PREFIX_QUEUE_DIVISOR`, which `flag_tests` pins.
            .default_value("4"),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            intro_budget_bytes: optional::<u64>(matches, id::INTRO_BUDGET_BYTES)?,
            intro_linking_reserve_bytes: optional::<u64>(matches, id::INTRO_LINKING_RESERVE_BYTES)?,
            intro_expiry_days: required::<u32>(matches, id::INTRO_EXPIRY_DAYS)?,
            intro_expiry_sweep_secs: required::<u64>(matches, id::INTRO_EXPIRY_SWEEP_SECS)?,
            intro_requester_per_hour: required::<u32>(matches, id::INTRO_REQUESTER_PER_HOUR)?,
            intro_requester_burst: required::<u32>(matches, id::INTRO_REQUESTER_BURST)?,
            intro_target_per_hour: required::<u32>(matches, id::INTRO_TARGET_PER_HOUR)?,
            intro_prefix_per_hour: required::<u32>(matches, id::INTRO_PREFIX_PER_HOUR)?,
            intro_prefix_burst: required::<u32>(matches, id::INTRO_PREFIX_BURST)?,
            intro_prefix_queue_divisor: required::<u32>(matches, id::INTRO_PREFIX_QUEUE_DIVISOR)?,
            linking: LinkingArgs::from_matches(matches)?,
        })
    }

    /// The time between two expiry sweeps, validated.
    ///
    /// # Errors
    /// [`SweepIntervalError`] when it is outside 60 to 86400 seconds.
    pub fn expiry_sweep_interval(&self) -> Result<ExpirySweepInterval, SweepIntervalError> {
        ExpirySweepInterval::from_secs(self.intro_expiry_sweep_secs)
    }

    /// The limits of the intro queues, validated as a set.
    /// `network_quota_bytes` is `--max-total-bytes` and `max_blobs_per_queue`
    /// is `--max-blobs-per-mailbox` (Q4).
    ///
    /// # Errors
    /// [`IntroLimitsError`] naming the value that is refused.
    pub fn limits(
        &self,
        network_quota_bytes: u64,
        max_blobs_per_queue: u32,
    ) -> Result<IntroLimits, IntroLimitsError> {
        let budget_bytes = self
            .intro_budget_bytes
            .unwrap_or_else(|| IntroLimits::default_budget(network_quota_bytes));
        let linking_reserve_bytes = self
            .intro_linking_reserve_bytes
            .unwrap_or_else(|| IntroLimits::default_reserve(budget_bytes));
        IntroLimits::new(IntroSettings {
            budget_bytes,
            linking_reserve_bytes,
            max_blobs_per_queue,
            prefix_queue_divisor: self.intro_prefix_queue_divisor,
            expiry_days: self.intro_expiry_days,
            requester_per_hour: self.intro_requester_per_hour,
            requester_burst: self.intro_requester_burst,
            target_per_hour: self.intro_target_per_hour,
            prefix_per_hour: self.intro_prefix_per_hour,
            prefix_burst: self.intro_prefix_burst,
        })
    }
}
