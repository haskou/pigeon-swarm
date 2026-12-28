// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the mailbox job classes and of the `Register` rate (ADR 0021 section 10):
//! `--max-mailbox-register-jobs`,
//! `--max-mailbox-write-jobs`, `--max-mailbox-read-jobs`,
//! `--register-burst-per-prefix` and `--registers-per-hour-per-prefix`,
//! validated at start-up by [`Config::validate`].
//!
//! A `/pigeon/mailbox/1` request runs on the blocking pool, off the swarm loop,
//! in one of three classes with a bound of its own (`crate::node`): a flood of
//! one class never takes a slot of another. The bounds and the defaults are the
//! values recorded in ADR 0021 section 10. The number
//! of blocking threads the runtime needs is the one sum of
//! [`Config::blocking_threads`], which `main` uses.

use std::{num::NonZeroUsize, ops::RangeInclusive, sync::LazyLock};

use clap::{Arg, ArgMatches, value_parser};
use pigeon_proto::mailbox_v1::limits::{
    MAX_CHALLENGE_REQUEST_BYTES, MAX_CLOSE_LINKING_REQUEST_BYTES,
    MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES, MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
    MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, MAX_GET_REQUEST_BYTES,
    MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES, MAX_PUT_INTRO_REQUEST_BYTES, MAX_PUT_REQUEST_BYTES,
    MAX_READ_INTRO_REQUEST_BYTES, MAX_READ_INTRO_RESPONSE_BYTES, MAX_REGISTER_REQUEST_BYTES,
    MAX_RESERVE_INTRO_REQUEST_BYTES, MAX_SMALL_RESPONSE_BYTES,
};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};
use crate::flag_range::{OutOfRange, nonzero_usize};
use crate::registry::rate::{DEFAULT_BURST, DEFAULT_PER_HOUR, RegisterRate, RegisterRateError};

/// The default `--max-mailbox-register-jobs` (ADR 0021 section 10).
pub const DEFAULT_REGISTER_JOBS: u32 = 16;
/// The default `--max-mailbox-write-jobs` (ADR 0021 section 10).
pub const DEFAULT_WRITE_JOBS: u32 = 32;
/// The default `--max-mailbox-read-jobs` (ADR 0021 section 10).
pub const DEFAULT_READ_JOBS: u32 = 32;
/// Valid `--max-mailbox-register-jobs`.
pub const REGISTER_JOBS_RANGE: RangeInclusive<u32> = 1..=256;
/// Valid `--max-mailbox-write-jobs`.
pub const WRITE_JOBS_RANGE: RangeInclusive<u32> = 1..=512;
/// Valid `--max-mailbox-read-jobs`.
pub const READ_JOBS_RANGE: RangeInclusive<u32> = 1..=512;

/// Bytes one `Register` slot holds at most: the largest request and the largest
/// answer of its one kind (a slot is taken before the request is handled).
pub const REGISTER_SLOT_BYTES: usize = MAX_REGISTER_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES;

/// Bytes one slot of the write class holds at most: the largest pair of request
/// and answer over `Put`, `PutIntro`, `ReadIntro`, `PublishLinkingBundle`,
/// `CloseLinking` and `ConfirmLinkingIntro`. `ReadIntro` is the largest: a
/// small request and an answer of up to 1 MiB of blobs.
pub const WRITE_SLOT_BYTES: usize = max_of(&[
    MAX_PUT_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
    MAX_PUT_INTRO_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
    MAX_READ_INTRO_REQUEST_BYTES + MAX_READ_INTRO_RESPONSE_BYTES,
    MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
    MAX_CLOSE_LINKING_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
    MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
]);

/// Bytes one slot of the read class holds at most: the largest pair over `Get`,
/// `ReserveIntro`, `FetchLinkingBundle` and every `Challenge`. `Get` is the
/// largest: a small request and an answer of up to 1 MiB of blobs. The answer
/// is bounded by the largest response of the protocol, that of `ReadIntro`
/// (the blobs of a `Get` plus a name each), which is never smaller.
pub const READ_SLOT_BYTES: usize = max_of(&[
    MAX_GET_REQUEST_BYTES + MAX_READ_INTRO_RESPONSE_BYTES,
    MAX_RESERVE_INTRO_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
    MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES + MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
    MAX_CHALLENGE_REQUEST_BYTES + MAX_SMALL_RESPONSE_BYTES,
]);

const fn max_of(values: &[usize]) -> usize {
    let mut largest = 0;
    let mut index = 0;
    while index < values.len() {
        if values[index] > largest {
            largest = values[index];
        }
        index += 1;
    }
    largest
}

/// The default of a job flag as `clap` takes it: text that lives for the whole
/// program. One source of truth: the constants above.
static DEFAULT_REGISTER_JOBS_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_REGISTER_JOBS.to_string());
static DEFAULT_WRITE_JOBS_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_WRITE_JOBS.to_string());
static DEFAULT_READ_JOBS_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_READ_JOBS.to_string());
static DEFAULT_BURST_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_BURST.to_string());
static DEFAULT_PER_HOUR_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_PER_HOUR.to_string());

/// Why a set of mailbox job bounds is refused at start-up. The text names the
/// flag, so the node can print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailboxJobLimitsError {
    /// A bound is outside its range.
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

impl From<OutOfRange> for MailboxJobLimitsError {
    fn from(refused: OutOfRange) -> Self {
        Self::OutOfRange {
            flag: refused.flag,
            min: refused.min,
            max: refused.max,
        }
    }
}

/// The validated bounds of the three classes of `/pigeon/mailbox/1` job: how
/// many requests of a class are in flight on the blocking pool at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxJobLimits {
    register: NonZeroUsize,
    write: NonZeroUsize,
    read: NonZeroUsize,
}

impl MailboxJobLimits {
    /// Validates the three bounds.
    ///
    /// # Errors
    /// [`MailboxJobLimitsError`] naming the flag that is out of range.
    pub fn new(register: u32, write: u32, read: u32) -> Result<Self, MailboxJobLimitsError> {
        Ok(Self {
            register: nonzero_usize(
                "--max-mailbox-register-jobs",
                register,
                &REGISTER_JOBS_RANGE,
            )?,
            write: nonzero_usize("--max-mailbox-write-jobs", write, &WRITE_JOBS_RANGE)?,
            read: nonzero_usize("--max-mailbox-read-jobs", read, &READ_JOBS_RANGE)?,
        })
    }

    /// Jobs of the `Register` class in flight at once.
    #[must_use]
    pub const fn register(&self) -> NonZeroUsize {
        self.register
    }

    /// Jobs of the write class in flight at once.
    #[must_use]
    pub const fn write(&self) -> NonZeroUsize {
        self.write
    }

    /// Jobs of the read class in flight at once.
    #[must_use]
    pub const fn read(&self) -> NonZeroUsize {
        self.read
    }

    /// The blocking threads of the three classes: one for each job.
    #[must_use]
    pub fn threads(&self) -> usize {
        self.register
            .get()
            .saturating_add(self.write.get())
            .saturating_add(self.read.get())
    }

    /// The most bytes the jobs in flight hold at once, requests and answers: each
    /// class bound times the bytes of its largest slot. At the defaults that is
    /// about 64 MiB (the write and read classes hold up to 1 MiB of blobs in an
    /// answer), at the ceilings about 1 GiB. The byte budgets are separate.
    #[must_use]
    pub fn memory_bound_bytes(&self) -> u64 {
        let class = |jobs: NonZeroUsize, slot_bytes: usize| {
            u64::try_from(jobs.get())
                .unwrap_or(u64::MAX)
                .saturating_mul(u64::try_from(slot_bytes).unwrap_or(u64::MAX))
        };
        class(self.register, REGISTER_SLOT_BYTES)
            .saturating_add(class(self.write, WRITE_SLOT_BYTES))
            .saturating_add(class(self.read, READ_SLOT_BYTES))
    }
}

/// The raw flags; [`Config::mailbox_job_limits`] and [`Config::register_rate`]
/// validate them.
#[derive(Clone, Debug)]
pub struct MailboxJobArgs {
    /// `Register` requests in flight on the blocking pool (ADR 0021 section 10). A request
    /// over the bound is dropped unanswered. 1 to 256.
    pub max_mailbox_register_jobs: u32,

    /// Requests that can change a stored row (`Put`, the intro and linking
    /// writes) in flight on the blocking pool (ADR 0021 section 10). A request over the
    /// bound is dropped unanswered. 1 to 512.
    pub max_mailbox_write_jobs: u32,

    /// Requests that only read (`Get`, `ReserveIntro`, `FetchLinkingBundle` and
    /// every challenge) in flight on the blocking pool (ADR 0021 section 10). A request over
    /// the bound is dropped unanswered. 1 to 512.
    pub max_mailbox_read_jobs: u32,

    /// `Register` requests one source prefix may send at once after being idle
    /// (ADR 0021 section 10): the default is one linking device in every network. 1 to 1024.
    pub register_burst_per_prefix: u32,

    /// `Register` requests one source prefix gets per hour (ADR 0021 section 10). A request
    /// over the rate is dropped unanswered, before any signature check. 1 to 3600.
    pub registers_per_hour_per_prefix: u32,
}

impl MailboxJobArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 5] {
        [
            option(
                id::MAX_MAILBOX_REGISTER_JOBS,
                "max-mailbox-register-jobs",
                "MAX_MAILBOX_REGISTER_JOBS",
                "PIGEON_MAX_MAILBOX_REGISTER_JOBS",
                "`Register` requests in flight on the blocking pool (ADR 0021 section 10). A \
                 request over \
                 the bound is dropped unanswered. 1 to 256",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_REGISTER_JOBS_TEXT.as_str()),
            option(
                id::MAX_MAILBOX_WRITE_JOBS,
                "max-mailbox-write-jobs",
                "MAX_MAILBOX_WRITE_JOBS",
                "PIGEON_MAX_MAILBOX_WRITE_JOBS",
                "Requests that can change a stored row (`Put`, the intro and linking writes) in \
                 flight on the blocking pool (ADR 0021 section 10). A request over the bound is \
                 dropped \
                 unanswered. 1 to 512",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_WRITE_JOBS_TEXT.as_str()),
            option(
                id::MAX_MAILBOX_READ_JOBS,
                "max-mailbox-read-jobs",
                "MAX_MAILBOX_READ_JOBS",
                "PIGEON_MAX_MAILBOX_READ_JOBS",
                "Requests that only read (`Get`, `ReserveIntro`, `FetchLinkingBundle` and every \
                 challenge) in flight on the blocking pool (ADR 0021 section 10). A request over \
                 the bound \
                 is dropped unanswered. 1 to 512",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_READ_JOBS_TEXT.as_str()),
            option(
                id::REGISTER_BURST_PER_PREFIX,
                "register-burst-per-prefix",
                "REGISTER_BURST_PER_PREFIX",
                "PIGEON_REGISTER_BURST_PER_PREFIX",
                "`Register` requests one source prefix may send at once after being idle (ADR \
                 0021 section 10): the default is one linking device in every network. 1 to 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_BURST_TEXT.as_str()),
            option(
                id::REGISTERS_PER_HOUR_PER_PREFIX,
                "registers-per-hour-per-prefix",
                "REGISTERS_PER_HOUR_PER_PREFIX",
                "PIGEON_REGISTERS_PER_HOUR_PER_PREFIX",
                "`Register` requests one source prefix gets per hour (ADR 0021 section 10). A \
                 request over \
                 the rate is dropped unanswered, before any signature check. 1 to 3600",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_PER_HOUR_TEXT.as_str()),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            max_mailbox_register_jobs: required::<u32>(matches, id::MAX_MAILBOX_REGISTER_JOBS)?,
            max_mailbox_write_jobs: required::<u32>(matches, id::MAX_MAILBOX_WRITE_JOBS)?,
            max_mailbox_read_jobs: required::<u32>(matches, id::MAX_MAILBOX_READ_JOBS)?,
            register_burst_per_prefix: required::<u32>(matches, id::REGISTER_BURST_PER_PREFIX)?,
            registers_per_hour_per_prefix: required::<u32>(
                matches,
                id::REGISTERS_PER_HOUR_PER_PREFIX,
            )?,
        })
    }
}

impl Config {
    /// The bounds of the three mailbox job classes, validated.
    ///
    /// # Errors
    /// [`MailboxJobLimitsError`] naming the flag that is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn mailbox_job_limits(&self) -> Result<MailboxJobLimits, MailboxJobLimitsError> {
        MailboxJobLimits::new(
            self.mailbox_jobs.max_mailbox_register_jobs,
            self.mailbox_jobs.max_mailbox_write_jobs,
            self.mailbox_jobs.max_mailbox_read_jobs,
        )
    }

    /// The `Register` rate of one source prefix, validated.
    ///
    /// # Errors
    /// [`RegisterRateError`] naming the flag that is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn register_rate(&self) -> Result<RegisterRate, RegisterRateError> {
        RegisterRate::new(
            self.mailbox_jobs.register_burst_per_prefix,
            self.mailbox_jobs.registers_per_hour_per_prefix,
        )
    }

    /// The blocking threads the runtime must allow: one for each job of every
    /// class (two directory classes and three mailbox classes), one for the
    /// intro expiry sweep of each network and one for the look for changed members of
    /// each private one: they are due at the same time. A node that stores objects has one for
    /// each read of the disk, one for the write of an object that it fetches and one for the
    /// look for orders of its owner. With
    /// fewer, a job past its bound would wait in the pending queue of tokio,
    /// which is unbounded; with this many no job waits there. This is the one
    /// sum, and `main` builds the runtime from it.
    ///
    /// # Errors
    /// A message naming the flag that is out of range.
    pub fn blocking_threads(&self) -> Result<usize, String> {
        let directory = self
            .verification_limits()
            .map_err(|error| error.to_string())?
            .blocking_threads();
        let mailbox = self
            .mailbox_job_limits()
            .map_err(|error| error.to_string())?
            .threads();
        // The sum of the directory holds the sweep of the public network.
        let private_networks = self
            .private_networks()
            .map_err(|error| error.to_string())?
            .len();
        let data_plane = self.data_plane().map_err(|error| error.to_string())?;
        let objects = if data_plane.store_cap.is_some() {
            let limits = self.serve_limits().map_err(|error| error.to_string())?;
            limits.settings().reads_at_once.saturating_add(2)
        } else {
            0
        };
        Ok(directory
            .saturating_add(mailbox)
            .saturating_add(private_networks.saturating_mul(2))
            .saturating_add(objects))
    }
}
