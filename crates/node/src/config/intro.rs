// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the intro queues (ADR 0021 section 2.7, card PS-499):
//! `--intro-budget-bytes`, `--intro-linking-reserve-bytes`, `--intro-expiry-days`
//! `--intro-expiry-sweep-secs` and the five rates of the intro limiter, validated together with
//! `--max-total-bytes` and `--max-blobs-per-mailbox` at start-up.
//!
//! Without `--intro-budget-bytes` the budget is 1/16 of `--max-total-bytes`; a
//! quota under 256 MiB gives a budget under the 16 MiB floor, and the node
//! refuses to start until the operator sets the budget.

use clap::Args;

use super::linking::LinkingArgs;
use crate::intro::{
    IntroLimits, IntroLimitsError, IntroSettings,
    sweep::{ExpirySweepInterval, SweepIntervalError},
};

/// The raw flags; [`IntroArgs::limits`] validates them.
#[derive(Args, Clone, Debug)]
pub struct IntroArgs {
    /// Bytes of the intro storage budget, separate from the mailbox quota
    /// (user decision 2026-10-24, Q6). At least 16 MiB. Default: 1/16 of
    /// `--max-total-bytes`.
    #[arg(long, env = "PIGEON_INTRO_BUDGET_BYTES")]
    pub intro_budget_bytes: Option<u64>,

    /// Bytes of the intro budget reserved for temporary linking queues (user
    /// decision 2026-10-24, Q10). At least 1 MiB. Default: 1/16 of the intro
    /// budget.
    #[arg(long, env = "PIGEON_INTRO_LINKING_RESERVE_BYTES")]
    pub intro_linking_reserve_bytes: Option<u64>,

    /// Days after which an unread intro blob is deleted (user decision
    /// 2026-10-24, Q9). 1 to 30.
    #[arg(long, env = "PIGEON_INTRO_EXPIRY_DAYS", default_value_t = 30)]
    pub intro_expiry_days: u32,

    /// Seconds between two sweeps that delete the expired intro blobs and give
    /// their budget back (PS-515). 60 to 86400. An expired blob is never served
    /// whether or not a sweep ran; the sweep only frees the space of queues that
    /// nobody writes to or reads.
    #[arg(long, env = "PIGEON_INTRO_EXPIRY_SWEEP_SECS", default_value_t = 3600)]
    pub intro_expiry_sweep_secs: u64,

    /// Intro tickets one requester (source prefix) may take per hour for one
    /// device (user decision 2026-10-24, Q1). 1 to 60.
    #[arg(long, env = "PIGEON_INTRO_REQUESTER_PER_HOUR", default_value_t = 10)]
    pub intro_requester_per_hour: u32,

    /// Intro tickets one requester may take for one device at once after being
    /// idle (Q1). 1 to 20, at most `--intro-requester-per-hour`.
    #[arg(long, env = "PIGEON_INTRO_REQUESTER_BURST", default_value_t = 5)]
    pub intro_requester_burst: u32,

    /// Intro tickets issued per hour for one device, over all requesters (Q1).
    /// 1 to 1000, at least `--intro-requester-per-hour`.
    #[arg(long, env = "PIGEON_INTRO_TARGET_PER_HOUR", default_value_t = 200)]
    pub intro_target_per_hour: u32,

    /// Intro tickets one source prefix may take per hour over all devices
    /// (user decision 2026-10-24, Q7). 1 to 1000.
    #[arg(long, env = "PIGEON_INTRO_PREFIX_PER_HOUR", default_value_t = 100)]
    pub intro_prefix_per_hour: u32,

    /// Intro tickets one source prefix may take over all devices at once after
    /// being idle (Q7). 1 to 100, at most `--intro-prefix-per-hour`.
    #[arg(long, env = "PIGEON_INTRO_PREFIX_BURST", default_value_t = 20)]
    pub intro_prefix_burst: u32,

    /// The publish rate of the temporary linking bundles (PS-616); nested here
    /// so the settings of the intro queues stay in one place.
    #[command(flatten)]
    pub linking: LinkingArgs,
}

impl IntroArgs {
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
            expiry_days: self.intro_expiry_days,
            requester_per_hour: self.intro_requester_per_hour,
            requester_burst: self.intro_requester_burst,
            target_per_hour: self.intro_target_per_hour,
            prefix_per_hour: self.intro_prefix_per_hour,
            prefix_burst: self.intro_prefix_burst,
        })
    }
}
