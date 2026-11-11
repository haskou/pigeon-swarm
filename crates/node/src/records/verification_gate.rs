// SPDX-License-Identifier: AGPL-3.0-only
//! The node's limit on concurrent record signature verifications (spec 4.5,
//! "Verification limit and its wait queue"; card PS-397): its validated sizes
//! and the one function that builds the gate.
//!
//! **One gate per node.** Every record store takes the same
//! `Arc<VerificationGate>` at open, so a publish through any of them (and, later,
//! a replica or bridge intake, which uses the same stores) draws on one limit.
//! A store that built a gate of its own would have a limit of its own, so
//! `VerificationGate::new` is banned in this crate (`clippy.toml`) and
//! `DirectoryStores::open_for` is its one call: the gate is built from the
//! validated [`VerificationLimits::limit`] and [`VerificationLimits::queue`]
//! at the one place that opens the store set, not from a function any store
//! could call again. Tests build their gates with `VerificationGate::for_tests`,
//! which a product build does not have.
//!
//! **The values** are the node's configuration (`crate::config`), never constants
//! spread through the code: the limit of concurrent verifications, the size of
//! the wait queue and the bound of directory jobs per class (the jobs bound the
//! memory of requests that are parked on the gate or on the database writer,
//! `crate::node`). Defaults and ranges are the security-lead picks recorded in
//! spec 4.5 under the user rule of 2026-11-04 (most security); the derivation
//! of the range of the job bound is on [`DIRECTORY_JOBS_RANGE`].

use std::num::NonZeroUsize;
#[cfg(test)]
use std::sync::Arc;

use pigeon_crypto::signature_gate::Gated;
#[cfg(test)]
use pigeon_crypto::signature_gate::VerificationGate;

use super::RecordStoreError;
#[cfg(test)]
use super::device_list::AccountKeyLookup;
#[cfg(test)]
use pigeon_crypto::identity_records::AccountKeys;
#[cfg(test)]
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

/// Valid `--max-concurrent-record-verifications`.
pub const LIMIT_RANGE: (u32, u32) = (1, 256);
/// The most the default limit reaches, whatever the machine: half of the
/// available parallelism, rounded up, but at most this (spec 4.5).
pub const DEFAULT_LIMIT_CAP: u32 = 64;
/// The default limit when the node cannot tell how many cores it has: one, the
/// safe side.
pub const FALLBACK_LIMIT: u32 = 1;
/// The default `--max-queued-record-verifications` (spec 4.5).
pub const DEFAULT_QUEUE: u32 = 64;
/// Valid `--max-queued-record-verifications`; zero is refused, because a queue of
/// zero would erase the wait queue the user decided on 2026-10-24.
pub const QUEUE_RANGE: (u32, u32) = (1, 1_024);
/// The default `--max-directory-jobs`, per class (spec 4.5): 32 MiB of requests
/// at most over both classes, at 64 KiB each.
pub const DEFAULT_DIRECTORY_JOBS: u32 = 256;
/// Valid `--max-directory-jobs`: from one up to this (security-lead ruling Q3,
/// SL-HOLD-PS397, spec 4.5). The top must exceed the top of the limit plus the
/// top of the queue, 256 + 1024 = 1280, or valid limit and queue pairs could
/// never start; 2048 does. At the top the node spawns up to 4097 blocking
/// threads on demand (`2 x 2048 + 1`) and holds up to 256 MiB of requests over
/// both classes (4096 requests of 64 KiB). The floor of one is harmless: the
/// pair check refuses a bound that does not exceed the limit plus the queue.
pub const DIRECTORY_JOBS_RANGE: (u32, u32) = (1, 2_048);

/// Blocking threads the directory share of the node needs beside its jobs: the
/// intro expiry sweep. The mailbox job classes add their own threads in
/// `Config::blocking_threads`, which is the number `main` gives the runtime.
const SWEEP_BLOCKING_THREADS: usize = 1;

/// Why a set of verification limits is refused at start-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerificationLimitsError {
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
    /// The publish job bound does not exceed the limit plus the queue, so a job
    /// could be dropped before the gate had a place for it, and the queue could
    /// never fill.
    #[error(
        "--max-directory-jobs must be greater than --max-concurrent-record-verifications plus --max-queued-record-verifications"
    )]
    JobsNotAboveLimitPlusQueue,
}

/// The limit on concurrent record verifications, the size of its wait queue and
/// the bound of directory jobs per class, validated as a set. Every number is at
/// least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationLimits {
    limit: NonZeroUsize,
    queue: NonZeroUsize,
    directory_jobs: NonZeroUsize,
}

impl VerificationLimits {
    /// Validates the three values and the pair check against the publish job
    /// bound. `limit` is `None` when the flag is not given: then it is
    /// [`Self::default_limit`] of `available_parallelism`, which the caller reads
    /// from the machine (`None` when it cannot).
    ///
    /// # Errors
    /// [`VerificationLimitsError`] naming the flag that is out of range, or the
    /// job bound that does not exceed the limit plus the queue.
    pub fn new(
        limit: Option<u32>,
        queue: u32,
        directory_jobs: u32,
        available_parallelism: Option<NonZeroUsize>,
    ) -> Result<Self, VerificationLimitsError> {
        let limit = limit.unwrap_or_else(|| Self::default_limit(available_parallelism));
        let limit = in_range("--max-concurrent-record-verifications", limit, LIMIT_RANGE)?;
        let queue = in_range("--max-queued-record-verifications", queue, QUEUE_RANGE)?;
        let directory_jobs =
            in_range("--max-directory-jobs", directory_jobs, DIRECTORY_JOBS_RANGE)?;
        // `usize` sums of values of at most 2048: no overflow.
        if directory_jobs.get() <= limit.get() + queue.get() {
            return Err(VerificationLimitsError::JobsNotAboveLimitPlusQueue);
        }
        Ok(Self {
            limit,
            queue,
            directory_jobs,
        })
    }

    /// The limit used when `--max-concurrent-record-verifications` is not given:
    /// half of `available_parallelism` rounded up, at most [`DEFAULT_LIMIT_CAP`],
    /// and [`FALLBACK_LIMIT`] when the machine cannot say (spec 4.5). Blocking
    /// threads compete with the async workers for the same cores, so the default
    /// leaves half of them to the event loop and the fetches.
    #[must_use]
    pub fn default_limit(available_parallelism: Option<NonZeroUsize>) -> u32 {
        let Some(cores) = available_parallelism else {
            return FALLBACK_LIMIT;
        };
        let half_rounded_up = cores.get().div_ceil(2);
        u32::try_from(half_rounded_up)
            .unwrap_or(DEFAULT_LIMIT_CAP)
            .min(DEFAULT_LIMIT_CAP)
    }

    /// Permits: the most signature checks that run at once.
    #[must_use]
    pub const fn limit(&self) -> NonZeroUsize {
        self.limit
    }

    /// The places of the wait queue.
    #[must_use]
    pub const fn queue(&self) -> NonZeroUsize {
        self.queue
    }

    /// The bound of directory jobs in flight for each of the two classes
    /// (publish and fetch).
    #[must_use]
    pub const fn directory_jobs(&self) -> NonZeroUsize {
        self.directory_jobs
    }

    /// The directory share of the blocking threads the runtime must allow: one
    /// for each job of both classes and one for the intro expiry sweep. The node
    /// adds the threads of the mailbox job classes (`Config::blocking_threads`
    /// is the sum the runtime gets). With fewer than the sum, a job past its
    /// bound would wait in the pending queue of tokio, which is unbounded; with
    /// the sum no job waits there (holder note H7). Saturates, which only
    /// widens the cap.
    #[must_use]
    pub fn blocking_threads(&self) -> usize {
        self.directory_jobs
            .get()
            .saturating_mul(2)
            .saturating_add(SWEEP_BLOCKING_THREADS)
    }
}

/// The refusal of a gated entry, or [`RecordStoreError::VerificationsBusy`] when
/// the gate was full. The one place that tells the two apart, so a busy gate
/// cannot be read as a refusal of the record, as `CorruptRecord` or as
/// `INVALID` (holder note E5): the `match` has no catch-all arm.
///
/// # Errors
/// [`RecordStoreError::VerificationsBusy`] for [`Gated::Busy`]: no signature ran
/// and the request is dropped.
pub(super) fn refused_or_busy<E>(gated: Gated<E>) -> Result<E, RecordStoreError> {
    match gated {
        Gated::Refused(refusal) => Ok(refusal),
        Gated::Busy => Err(RecordStoreError::VerificationsBusy),
    }
}

/// `value` as a nonzero count if it is inside `range`.
fn in_range(
    flag: &'static str,
    value: u32,
    range: (u32, u32),
) -> Result<NonZeroUsize, VerificationLimitsError> {
    let (min, max) = range;
    let out_of_range = VerificationLimitsError::OutOfRange { flag, min, max };
    if !(min..=max).contains(&value) {
        return Err(out_of_range);
    }
    usize::try_from(value)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or(out_of_range)
}

/// A gate with room for every test that does not test the gate: 64 permits and
/// 64 waiting places. `VerificationGate::for_tests` is the test-only
/// constructor; a product build does not have it.
#[cfg(test)]
pub(crate) fn roomy_gate_for_tests() -> Arc<VerificationGate> {
    let sixty_four = NonZeroUsize::MIN.saturating_add(63);
    Arc::new(VerificationGate::for_tests(sixty_four, sixty_four))
}

/// The keys of `account_id` through `lookup`, with the slot of a roomy gate: for
/// tests that do not test the gate.
#[cfg(test)]
pub(crate) fn keys_of(
    lookup: &dyn AccountKeyLookup,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<Option<AccountKeys>, RecordStoreError> {
    lookup.account_keys(account_id, &mut roomy_gate_for_tests().slot())
}

#[cfg(test)]
mod tests;
