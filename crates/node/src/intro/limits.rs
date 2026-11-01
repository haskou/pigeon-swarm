// SPDX-License-Identifier: AGPL-3.0-only
//! The validated limits of the intro queues (ADR 0021 section 2.7): the intro
//! storage budget, the linking reserve, the caps derived from them, the expiry
//! and the rates of the intro limiter. They live in the node configuration
//! (`crate::config`), never as constants in the code that uses them.

use std::{num::NonZeroU32, time::Duration};

use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;

/// The largest bucket of a first message, 256 KiB (spec section 4.5).
pub(super) const LARGEST_BUCKET_BYTES: u64 = MAX_BLOB_BYTES as u64;

/// How many largest-bucket blobs the budget must hold at least: the per-prefix
/// share is 1/64 of the budget, so a floor of 64 buckets keeps one largest blob
/// admissible (ADR 0021 section 2.7, "Validation floor").
const MIN_BUDGET_BUCKETS: u64 = 64;

/// How many largest-bucket blobs the cap of one queue holds at least, so that
/// the per-(prefix, queue) sub-cap of 1/4 still admits one largest blob at the
/// budget floor (user decision 2026-10-31, backlog audit Q1 option d).
const MIN_QUEUE_CAP_BUCKETS: u64 = 4;

/// How many largest-bucket blobs the linking reserve must hold at least, so a
/// few provisioning blobs fit (ADR 0021 section 2.7).
const MIN_RESERVE_BUCKETS: u64 = 4;

/// Smallest intro budget: 64 x 256 KiB = 16 MiB (ADR 0021 section 2.7).
pub const MIN_BUDGET_BYTES: u64 = MIN_BUDGET_BUCKETS * LARGEST_BUCKET_BYTES;

/// Smallest linking reserve: 4 x 256 KiB = 1 MiB (ADR 0021 section 2.7).
pub const MIN_LINKING_RESERVE_BYTES: u64 = MIN_RESERVE_BUCKETS * LARGEST_BUCKET_BYTES;

/// The budget is `network quota / 16` unless set (user decision 2026-10-24,
/// Q6; ADR 0021 section 2.7).
pub const BUDGET_DIVISOR: u64 = 16;

/// The linking reserve is `budget / 16` unless set (user decision 2026-10-24,
/// Q10; ADR 0021 section 2.7).
pub const RESERVE_DIVISOR: u64 = 16;

/// The per-queue cap and the per-prefix share are `budget / 64` (ADR 0021
/// section 2.7), each with its own floor.
pub const SHARE_DIVISOR: u64 = 64;

/// Smallest per-queue byte cap: 4 x 256 KiB = 1 MiB (user decision 2026-10-31,
/// Q1 option d). Below a 64 MiB budget `budget / 64` is smaller, and the cap of
/// a queue would be too small for a sub-cap of 1/4 to admit one largest blob.
pub const MIN_QUEUE_CAP_BYTES: u64 = MIN_QUEUE_CAP_BUCKETS * LARGEST_BUCKET_BYTES;

/// The per-(source prefix, queue) sub-cap is `1 / divisor` of the cap of the
/// queue unless set (user decision 2026-10-30, backlog audit Q2; spec section
/// 4, "Residuals become code fixes").
pub const DEFAULT_PREFIX_QUEUE_DIVISOR: u32 = 4;

/// Smallest `--intro-prefix-queue-divisor`: 1 would give one prefix the whole
/// queue, which is the escape the sub-cap closes.
pub const MIN_PREFIX_QUEUE_DIVISOR: u32 = 2;

/// An unread intro blob expires after at most 30 days, the value of libsignal's
/// `MAX_UNACKNOWLEDGED_SESSION_AGE` (ADR 0011; ADR 0021 section 2.7, user
/// decision 2026-10-24, Q9). A longer wait would keep a session start that is
/// unusable anyway.
pub const MAX_EXPIRY_DAYS: u32 = 30;

/// Valid `--intro-requester-per-hour`.
pub const REQUESTER_PER_HOUR_RANGE: (u32, u32) = (1, 60);
/// Valid `--intro-requester-burst`.
pub const REQUESTER_BURST_RANGE: (u32, u32) = (1, 20);
/// Valid `--intro-target-per-hour`.
pub const TARGET_PER_HOUR_RANGE: (u32, u32) = (1, 1_000);
/// Valid `--intro-prefix-per-hour`.
pub const PREFIX_PER_HOUR_RANGE: (u32, u32) = (1, 1_000);
/// Valid `--intro-prefix-burst`.
pub const PREFIX_BURST_RANGE: (u32, u32) = (1, 100);

/// Until the outer pad makes every blob exactly one bucket (PS-033 criterion 3),
/// an intro blob must be longer than the 4 KiB bucket, that is, at least one
/// byte more (ADR 0021 section 2.7, `PutIntro` step 2). Then the check becomes
/// exactly 16, 64 or 256 KiB.
pub const MIN_INTRO_BLOB_BYTES: usize = 4 * 1024 + 1;

const SECONDS_PER_DAY: u64 = 86_400;

/// Why a set of intro limits is refused at start-up. The text names the flag,
/// never a value that was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntroLimitsError {
    /// The budget is below 64 x 256 KiB, so one largest blob would not fit in
    /// a prefix's share. When the budget is derived from a small network
    /// quota, the operator sets `--intro-budget-bytes` explicitly.
    #[error(
        "--intro-budget-bytes (default: --max-total-bytes / 16) must be at least {MIN_BUDGET_BYTES} bytes"
    )]
    BudgetBelowFloor,
    /// The linking reserve is below 4 x 256 KiB.
    #[error("--intro-linking-reserve-bytes must be at least {MIN_LINKING_RESERVE_BYTES} bytes")]
    ReserveBelowFloor,
    /// The reserve leaves less than one largest blob for strangers' queues.
    #[error("--intro-linking-reserve-bytes must leave at least 256 KiB of --intro-budget-bytes")]
    ReserveLeavesNoRoom,
    /// The expiry is zero or above the 30 days of the session start.
    #[error("--intro-expiry-days must be between 1 and {MAX_EXPIRY_DAYS}")]
    ExpiryOutOfRange,
    /// A rate is zero or outside its range.
    #[error("{flag} must be between {min} and {max}")]
    RateOutOfRange {
        /// The flag of the offending value.
        flag: &'static str,
        /// Lowest valid value.
        min: u32,
        /// Highest valid value.
        max: u32,
    },
    /// A burst is above its hourly rate.
    #[error("{flag} must not exceed its hourly rate")]
    BurstAboveRate {
        /// The flag of the burst.
        flag: &'static str,
    },
    /// The hourly limit of a target is below the hourly rate of one requester,
    /// so one requester could not use its own allowance.
    #[error("--intro-target-per-hour must be at least --intro-requester-per-hour")]
    TargetBelowRequester,
    /// The queue holds no blob at all.
    #[error("--max-blobs-per-mailbox must be greater than zero")]
    NoBlobsPerQueue,
    /// The divisor of the per-(prefix, queue) sub-cap is below 2, so one prefix
    /// could fill a queue.
    #[error("--intro-prefix-queue-divisor must be at least {MIN_PREFIX_QUEUE_DIVISOR}")]
    PrefixQueueDivisorTooSmall,
    /// The divisor leaves a prefix less than one largest blob in a queue, so a
    /// first message of the largest bucket could never be written.
    #[error(
        "--intro-prefix-queue-divisor must leave each source prefix at least 256 KiB of a queue's byte cap"
    )]
    PrefixQueueCapBelowLargestBlob,
    /// The queue holds fewer blobs than the divisor, so the blob sub-cap would
    /// be zero.
    #[error("--max-blobs-per-mailbox must be at least --intro-prefix-queue-divisor")]
    TooFewBlobsForPrefixQueueDivisor,
}

/// The raw numbers, before validation. See [`IntroLimits::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntroSettings {
    /// Bytes of the intro storage budget of the network.
    pub budget_bytes: u64,
    /// Bytes of the budget reserved for temporary linking queues.
    pub linking_reserve_bytes: u64,
    /// Most blobs in one intro queue (`max_blobs_per_mailbox`, Q4).
    pub max_blobs_per_queue: u32,
    /// One source prefix may hold at most `1 / divisor` of a queue's cap, in
    /// bytes and in blobs, in that queue.
    pub prefix_queue_divisor: u32,
    /// Days after which an unread intro blob expires.
    pub expiry_days: u32,
    /// `ReserveIntro` tickets per hour for one requester and one target.
    pub requester_per_hour: u32,
    /// Tickets one requester may take at once for one target.
    pub requester_burst: u32,
    /// Tickets per hour for one target, over all requesters.
    pub target_per_hour: u32,
    /// Tickets per hour for one source prefix over all targets.
    pub prefix_per_hour: u32,
    /// Tickets one source prefix may take at once over all targets.
    pub prefix_burst: u32,
}

/// The rates of the three buckets of the intro limiter, validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntroRates {
    pub(super) requester_per_hour: NonZeroU32,
    pub(super) requester_burst: NonZeroU32,
    pub(super) target_per_hour: NonZeroU32,
    pub(super) prefix_per_hour: NonZeroU32,
    pub(super) prefix_burst: NonZeroU32,
}

/// The limits of the intro queues, validated as a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntroLimits {
    budget_bytes: u64,
    linking_reserve_bytes: u64,
    max_blobs_per_queue: u32,
    prefix_queue_divisor: u32,
    expiry: Duration,
    rates: IntroRates,
}

impl IntroLimits {
    /// Validates `settings`: the floors of ADR 0021 section 2.7 (budget at
    /// least 16 MiB, reserve at least 1 MiB), a reserve that leaves room for
    /// strangers, the divisor of the per-(prefix, queue) sub-cap together with
    /// the queue cap and the blob cap it divides, the expiry up to 30 days and
    /// the rates of the limiter.
    ///
    /// # Errors
    /// [`IntroLimitsError`] naming the first value that is refused.
    pub fn new(settings: IntroSettings) -> Result<Self, IntroLimitsError> {
        if settings.budget_bytes < MIN_BUDGET_BYTES {
            return Err(IntroLimitsError::BudgetBelowFloor);
        }
        if settings.linking_reserve_bytes < MIN_LINKING_RESERVE_BYTES {
            return Err(IntroLimitsError::ReserveBelowFloor);
        }
        let stranger_slice = settings
            .budget_bytes
            .saturating_sub(settings.linking_reserve_bytes);
        if stranger_slice < LARGEST_BUCKET_BYTES {
            return Err(IntroLimitsError::ReserveLeavesNoRoom);
        }
        if settings.max_blobs_per_queue == 0 {
            return Err(IntroLimitsError::NoBlobsPerQueue);
        }
        Self::check_prefix_queue_divisor(&settings)?;
        if !(1..=MAX_EXPIRY_DAYS).contains(&settings.expiry_days) {
            return Err(IntroLimitsError::ExpiryOutOfRange);
        }
        Ok(Self {
            budget_bytes: settings.budget_bytes,
            linking_reserve_bytes: settings.linking_reserve_bytes,
            max_blobs_per_queue: settings.max_blobs_per_queue,
            prefix_queue_divisor: settings.prefix_queue_divisor,
            expiry: Duration::from_secs(u64::from(settings.expiry_days) * SECONDS_PER_DAY),
            rates: IntroRates::new(&settings)?,
        })
    }

    /// The sub-cap divides two other limits, so it is checked against both:
    /// the cap of a queue in bytes must leave a prefix one largest blob, and
    /// the cap in blobs must leave it one blob.
    fn check_prefix_queue_divisor(settings: &IntroSettings) -> Result<(), IntroLimitsError> {
        let divisor = settings.prefix_queue_divisor;
        if divisor < MIN_PREFIX_QUEUE_DIVISOR {
            return Err(IntroLimitsError::PrefixQueueDivisorTooSmall);
        }
        if queue_cap_of(settings.budget_bytes) / u64::from(divisor) < LARGEST_BUCKET_BYTES {
            return Err(IntroLimitsError::PrefixQueueCapBelowLargestBlob);
        }
        if settings.max_blobs_per_queue < divisor {
            return Err(IntroLimitsError::TooFewBlobsForPrefixQueueDivisor);
        }
        Ok(())
    }

    /// The budget when `--intro-budget-bytes` is not given: 1/16 of the
    /// network quota.
    #[must_use]
    pub const fn default_budget(network_quota_bytes: u64) -> u64 {
        network_quota_bytes / BUDGET_DIVISOR
    }

    /// The reserve when `--intro-linking-reserve-bytes` is not given: 1/16 of
    /// the budget.
    #[must_use]
    pub const fn default_reserve(budget_bytes: u64) -> u64 {
        budget_bytes / RESERVE_DIVISOR
    }

    /// The bytes of the whole intro budget.
    #[must_use]
    pub const fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }

    /// The bytes of the linking reserve, a slice of the budget.
    #[must_use]
    pub const fn linking_reserve_bytes(&self) -> u64 {
        self.linking_reserve_bytes
    }

    /// The bytes strangers' queues may use: the budget without the reserve.
    #[must_use]
    pub const fn stranger_slice_bytes(&self) -> u64 {
        self.budget_bytes - self.linking_reserve_bytes
    }

    /// Most bytes in one intro queue: `max(budget / 64, 1 MiB)`.
    #[must_use]
    pub const fn queue_cap_bytes(&self) -> u64 {
        queue_cap_of(self.budget_bytes)
    }

    /// Most unconfirmed bytes one source prefix may hold over all queues:
    /// `max(budget / 64, 256 KiB)`.
    #[must_use]
    pub const fn prefix_share_cap_bytes(&self) -> u64 {
        let share = self.budget_bytes / SHARE_DIVISOR;
        if share > LARGEST_BUCKET_BYTES {
            share
        } else {
            LARGEST_BUCKET_BYTES
        }
    }

    /// Most unconfirmed bytes one source prefix may hold in one queue: the
    /// byte cap of the queue divided by `--intro-prefix-queue-divisor`. At
    /// least 256 KiB (validated).
    #[must_use]
    pub fn prefix_queue_cap_bytes(&self) -> u64 {
        self.queue_cap_bytes() / u64::from(self.prefix_queue_divisor)
    }

    /// Most unconfirmed blobs one source prefix may hold in one queue:
    /// `max_blobs_per_mailbox / divisor`, rounded down. At least 1 (validated).
    #[must_use]
    pub const fn prefix_queue_max_blobs(&self) -> u32 {
        self.max_blobs_per_queue / self.prefix_queue_divisor
    }

    /// Most blobs in one intro queue.
    #[must_use]
    pub const fn max_blobs_per_queue(&self) -> u32 {
        self.max_blobs_per_queue
    }

    /// How long an unread intro blob stays.
    #[must_use]
    pub const fn expiry(&self) -> Duration {
        self.expiry
    }

    /// The rates of the intro limiter.
    #[must_use]
    pub const fn rates(&self) -> IntroRates {
        self.rates
    }
}

impl IntroRates {
    fn new(settings: &IntroSettings) -> Result<Self, IntroLimitsError> {
        let requester_per_hour = checked(
            "--intro-requester-per-hour",
            settings.requester_per_hour,
            REQUESTER_PER_HOUR_RANGE,
        )?;
        let requester_burst = checked(
            "--intro-requester-burst",
            settings.requester_burst,
            REQUESTER_BURST_RANGE,
        )?;
        let target_per_hour = checked(
            "--intro-target-per-hour",
            settings.target_per_hour,
            TARGET_PER_HOUR_RANGE,
        )?;
        let prefix_per_hour = checked(
            "--intro-prefix-per-hour",
            settings.prefix_per_hour,
            PREFIX_PER_HOUR_RANGE,
        )?;
        let prefix_burst = checked(
            "--intro-prefix-burst",
            settings.prefix_burst,
            PREFIX_BURST_RANGE,
        )?;
        if requester_burst > requester_per_hour {
            return Err(IntroLimitsError::BurstAboveRate {
                flag: "--intro-requester-burst",
            });
        }
        if prefix_burst > prefix_per_hour {
            return Err(IntroLimitsError::BurstAboveRate {
                flag: "--intro-prefix-burst",
            });
        }
        if target_per_hour < requester_per_hour {
            return Err(IntroLimitsError::TargetBelowRequester);
        }
        Ok(Self {
            requester_per_hour,
            requester_burst,
            target_per_hour,
            prefix_per_hour,
            prefix_burst,
        })
    }
}

/// The byte cap of a queue under `budget_bytes`, before validation.
const fn queue_cap_of(budget_bytes: u64) -> u64 {
    let share = budget_bytes / SHARE_DIVISOR;
    if share > MIN_QUEUE_CAP_BYTES {
        share
    } else {
        MIN_QUEUE_CAP_BYTES
    }
}

fn checked(
    flag: &'static str,
    value: u32,
    (min, max): (u32, u32),
) -> Result<NonZeroU32, IntroLimitsError> {
    NonZeroU32::new(value)
        .filter(|value| (min..=max).contains(&value.get()))
        .ok_or(IntroLimitsError::RateOutOfRange { flag, min, max })
}
