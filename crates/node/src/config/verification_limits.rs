// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the limit on concurrent record signature verifications (spec
//! 4.5, card PS-397): `--max-concurrent-record-verifications`,
//! `--max-queued-record-verifications` and `--max-directory-jobs`, validated as
//! a set at start-up. The sizes, defaults and ranges are in
//! [`crate::records::verification_gate`].
//!
//! Without `--max-concurrent-record-verifications` the limit is half of the
//! cores the machine reports, rounded up, at most 64, and 1 when the machine
//! cannot say. The flag has no `clap` default for that reason: a default
//! computed from the host would be pinned by the surface snapshot as one
//! machine's value.

use std::num::NonZeroUsize;
use std::sync::LazyLock;
use std::thread::available_parallelism;

use clap::{Arg, ArgMatches, value_parser};

use super::{
    builder::{ExtractError, option, optional, required},
    id,
};
use crate::directory::{PublishShareError, publish_share};
use crate::records::verification_gate::{
    DEFAULT_DIRECTORY_JOBS, DEFAULT_QUEUE, VerificationLimits, VerificationLimitsError,
};

/// The default of `--max-queued-record-verifications`, as `clap` takes it: text
/// that lives for the whole program. One source of truth: the constant of the
/// verification gate.
static DEFAULT_QUEUE_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_QUEUE.to_string());

/// The default of `--max-directory-jobs`, as `clap` takes it.
static DEFAULT_DIRECTORY_JOBS_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_DIRECTORY_JOBS.to_string());

/// The raw flags; [`VerificationArgs::limits`] validates them.
#[derive(Clone, Debug)]
pub struct VerificationArgs {
    /// Most record signature checks that run at once, over everything the node
    /// verifies for the directory (spec 4.5, user rule 2026-11-04). 1 to 256.
    /// Default: half of the available parallelism rounded up, at most 64, and 1
    /// when the node cannot tell.
    pub max_concurrent_record_verifications: Option<u32>,

    /// Requests that wait for a verification place when every one is taken, in
    /// arrival order (user decision 2026-10-24, spec 4.5). A request that finds
    /// the queue full is dropped unanswered. 1 to 1024; zero is refused.
    pub max_queued_record_verifications: u32,

    /// Directory requests in flight on the blocking pool for each of two
    /// classes, publishes and fetches, so queued request memory is bounded
    /// (spec 4.5). A request over its class bound is dropped unanswered, as one
    /// over the rate is. Must exceed the verification limit plus the queue.
    /// 1 to 2048.
    pub max_directory_jobs: u32,

    /// Publish requests one source prefix may have in flight, from admission until
    /// the answer is taken (spec 4.5, user rule 2026-11-04, card PS-399). At least
    /// 1 and at most `--max-concurrent-record-verifications`. Default: 2, or that
    /// limit when it is smaller.
    pub max_concurrent_publishes_per_prefix: Option<u32>,
}

impl VerificationArgs {
    /// The arguments of these flags.
    pub(super) fn arguments() -> [Arg; 4] {
        [
            option(
                id::MAX_CONCURRENT_RECORD_VERIFICATIONS,
                "max-concurrent-record-verifications",
                "MAX_CONCURRENT_RECORD_VERIFICATIONS",
                "PIGEON_MAX_CONCURRENT_RECORD_VERIFICATIONS",
                "Most record signature checks that run at once, over everything the node \
                 verifies for the directory (spec §4.5, user rule 2026-11-04). 1 to 256. \
                 Default: half of the available parallelism rounded up, at most 64, and 1 \
                 when the node cannot tell",
            )
            .value_parser(value_parser!(u32)),
            option(
                id::MAX_QUEUED_RECORD_VERIFICATIONS,
                "max-queued-record-verifications",
                "MAX_QUEUED_RECORD_VERIFICATIONS",
                "PIGEON_MAX_QUEUED_RECORD_VERIFICATIONS",
                "Requests that wait for a verification place when every one is taken, in \
                 arrival order (user decision 2026-10-24, spec §4.5). A request that finds the \
                 queue full is dropped unanswered. 1 to 1024; zero is refused",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_QUEUE_TEXT.as_str()),
            option(
                id::MAX_DIRECTORY_JOBS,
                "max-directory-jobs",
                "MAX_DIRECTORY_JOBS",
                "PIGEON_MAX_DIRECTORY_JOBS",
                "Directory requests in flight for each of two classes, publishes and fetches, \
                 so queued request memory is bounded (spec §4.5). A request over its class bound \
                 is dropped unanswered, as one over the rate is. Must exceed \
                 `--max-concurrent-record-verifications` plus `--max-queued-record-verifications`. \
                 1 to 2048",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_DIRECTORY_JOBS_TEXT.as_str()),
            option(
                id::MAX_CONCURRENT_PUBLISHES_PER_PREFIX,
                "max-concurrent-publishes-per-prefix",
                "MAX_CONCURRENT_PUBLISHES_PER_PREFIX",
                "PIGEON_MAX_CONCURRENT_PUBLISHES_PER_PREFIX",
                "Publish requests one source prefix may have in flight, from admission until the \
                 answer is taken (spec §4.5). A publish over the share is dropped \
                 unanswered before it takes a job or a place in the verification queue. At least 1 \
                 and at most `--max-concurrent-record-verifications`. Default: 2, or that limit \
                 when it is smaller",
            )
            .value_parser(value_parser!(u32)),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            max_concurrent_record_verifications: optional::<u32>(
                matches,
                id::MAX_CONCURRENT_RECORD_VERIFICATIONS,
            )?,
            max_queued_record_verifications: required::<u32>(
                matches,
                id::MAX_QUEUED_RECORD_VERIFICATIONS,
            )?,
            max_directory_jobs: required::<u32>(matches, id::MAX_DIRECTORY_JOBS)?,
            max_concurrent_publishes_per_prefix: optional::<u32>(
                matches,
                id::MAX_CONCURRENT_PUBLISHES_PER_PREFIX,
            )?,
        })
    }

    /// The limits, validated as a set, with the default limit read from the
    /// machine.
    ///
    /// # Errors
    /// [`VerificationLimitsError`] naming the flag that is out of range or the
    /// pair that is inconsistent.
    pub fn limits(&self) -> Result<VerificationLimits, VerificationLimitsError> {
        self.limits_for(available_parallelism().ok())
    }

    /// [`Self::limits`] for a machine with `available` cores (`None`: it cannot
    /// say), so a test does not depend on the host.
    ///
    /// # Errors
    /// As [`Self::limits`].
    pub fn limits_for(
        &self,
        available: Option<NonZeroUsize>,
    ) -> Result<VerificationLimits, VerificationLimitsError> {
        VerificationLimits::new(
            self.max_concurrent_record_verifications,
            self.max_queued_record_verifications,
            self.max_directory_jobs,
            available,
        )
    }

    /// The share of publishes one source prefix may have in flight, validated
    /// against the verification limit it is clamped to.
    ///
    /// # Errors
    /// [`PublishShareError`] when the share is zero or above the limit, or the
    /// limit itself is refused.
    pub fn publish_share(&self) -> Result<NonZeroUsize, PublishShareError> {
        self.publish_share_for(available_parallelism().ok())
    }

    /// [`Self::publish_share`] for a machine with `available` cores, so a test
    /// does not depend on the host.
    ///
    /// # Errors
    /// As [`Self::publish_share`].
    pub fn publish_share_for(
        &self,
        available: Option<NonZeroUsize>,
    ) -> Result<NonZeroUsize, PublishShareError> {
        let limit = self.limits_for(available)?.limit();
        publish_share(self.max_concurrent_publishes_per_prefix, limit)
    }
}
