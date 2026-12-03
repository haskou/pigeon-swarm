// SPDX-License-Identifier: AGPL-3.0-only
//! The validated limits of the one-time prekeys (ADR 0014 section 2.7): the
//! defaults live in the node configuration (`crate::config`) and the valid
//! range of each flag is a constant here; the code that uses a limit never
//! holds its own number.

use std::{num::NonZeroU32, ops::RangeInclusive};

use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

use crate::flag_range::{OutOfRange, nonzero_u32};

/// Valid `--prekey-requester-per-hour` (ADR 0014 section 2.7).
pub const REQUESTER_PER_HOUR_RANGE: RangeInclusive<u32> = 1..=60;
/// Valid `--prekey-requester-burst`.
pub const REQUESTER_BURST_RANGE: RangeInclusive<u32> = 1..=20;
/// Valid `--prekey-target-per-hour`.
pub const TARGET_PER_HOUR_RANGE: RangeInclusive<u32> = 1..=1_000;
/// Valid `--max-one-time-prekeys-per-device`: up to the wire maximum of one
/// batch (ADR 0014 section 2.8).
pub const POOL_SIZE_RANGE: RangeInclusive<u32> = 1..=100;
// The range stops at the wire maximum; a change of one must change the other.
const _: () = assert!(*POOL_SIZE_RANGE.end() as usize == MAX_ONE_TIME_PREKEYS_PER_PUBLISH);

/// Why a set of prekey limits is refused at start-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PrekeyLimitsError {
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
    /// The burst of a requester is larger than its hourly rate.
    #[error("--prekey-requester-burst must not exceed --prekey-requester-per-hour")]
    BurstAboveRate,
    /// The hourly limit of a target is below the hourly rate of one requester,
    /// so one requester could not use its own allowance.
    #[error("--prekey-target-per-hour must be at least --prekey-requester-per-hour")]
    TargetBelowRequester,
}

impl From<OutOfRange> for PrekeyLimitsError {
    fn from(refused: OutOfRange) -> Self {
        Self::OutOfRange {
            flag: refused.flag,
            min: refused.min,
            max: refused.max,
        }
    }
}

/// The limits of the one-time prekeys, validated as a set. Every number is at
/// least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrekeyLimits {
    requester_per_hour: NonZeroU32,
    requester_burst: NonZeroU32,
    target_per_hour: NonZeroU32,
    pool_size: NonZeroU32,
}

impl PrekeyLimits {
    /// Validates the four values and the two pair checks of ADR 0014 section
    /// 2.7: the burst is at most the hourly rate, and the hourly limit of a
    /// target is at least the hourly rate of one requester.
    ///
    /// # Errors
    /// [`PrekeyLimitsError`] naming the first value that is refused.
    pub fn new(
        requester_per_hour: u32,
        requester_burst: u32,
        target_per_hour: u32,
        pool_size: u32,
    ) -> Result<Self, PrekeyLimitsError> {
        let requester_per_hour = nonzero_u32(
            "--prekey-requester-per-hour",
            requester_per_hour,
            &REQUESTER_PER_HOUR_RANGE,
        )?;
        let requester_burst = nonzero_u32(
            "--prekey-requester-burst",
            requester_burst,
            &REQUESTER_BURST_RANGE,
        )?;
        let target_per_hour = nonzero_u32(
            "--prekey-target-per-hour",
            target_per_hour,
            &TARGET_PER_HOUR_RANGE,
        )?;
        let pool_size = nonzero_u32(
            "--max-one-time-prekeys-per-device",
            pool_size,
            &POOL_SIZE_RANGE,
        )?;
        if requester_burst > requester_per_hour {
            return Err(PrekeyLimitsError::BurstAboveRate);
        }
        if target_per_hour < requester_per_hour {
            return Err(PrekeyLimitsError::TargetBelowRequester);
        }
        Ok(Self {
            requester_per_hour,
            requester_burst,
            target_per_hour,
            pool_size,
        })
    }

    /// One-time prekeys per hour per requester and target device.
    #[must_use]
    pub const fn requester_per_hour(&self) -> NonZeroU32 {
        self.requester_per_hour
    }

    /// One-time prekeys a requester may take at once from a full bucket.
    #[must_use]
    pub const fn requester_burst(&self) -> NonZeroU32 {
        self.requester_burst
    }

    /// One-time prekeys per hour handed out for a target device, whoever asks.
    #[must_use]
    pub const fn target_per_hour(&self) -> NonZeroU32 {
        self.target_per_hour
    }

    /// Most one-time prekeys the node holds for one device.
    #[must_use]
    pub const fn pool_size(&self) -> NonZeroU32 {
        self.pool_size
    }
}
