// SPDX-License-Identifier: AGPL-3.0-only
//! The sizes of the verification gate:
//! defaults, range ends and the pair check against the job bound.

use std::num::NonZeroUsize;

use super::{
    DEFAULT_DIRECTORY_JOBS, DEFAULT_LIMIT_CAP, DEFAULT_QUEUE, DIRECTORY_JOBS_RANGE, FALLBACK_LIMIT,
    LIMIT_RANGE, QUEUE_RANGE, VerificationLimits, VerificationLimitsError,
};

fn cores(count: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(count)
}

fn flag_refused(result: Result<VerificationLimits, VerificationLimitsError>) -> &'static str {
    match result.unwrap_err() {
        VerificationLimitsError::OutOfRange { flag, .. } => flag,
        VerificationLimitsError::JobsNotAboveLimitPlusQueue => "jobs not above limit plus queue",
    }
}

#[test]
fn default_limit_when_available_parallelism_fails() {
    assert_eq!(VerificationLimits::default_limit(None), FALLBACK_LIMIT);
    assert_eq!(FALLBACK_LIMIT, 1);
}

#[test]
fn the_default_limit_is_half_the_cores_rounded_up() {
    let defaults: Vec<u32> = [1, 2, 3, 4, 7, 8]
        .into_iter()
        .map(|count| VerificationLimits::default_limit(cores(count)))
        .collect();
    assert_eq!(defaults, [1, 1, 2, 2, 4, 4]);
}

#[test]
fn the_default_limit_stops_at_its_cap_whatever_the_machine() {
    for count in [127, 128, 129, 1_000, usize::MAX] {
        assert_eq!(
            VerificationLimits::default_limit(cores(count)),
            DEFAULT_LIMIT_CAP,
            "{count} cores"
        );
    }
    assert_eq!(DEFAULT_LIMIT_CAP, 64);
}

#[test]
fn the_defaults_start() {
    let limits =
        VerificationLimits::new(None, DEFAULT_QUEUE, DEFAULT_DIRECTORY_JOBS, cores(8)).unwrap();
    assert_eq!(limits.limit().get(), 4);
    assert_eq!(limits.queue().get(), 64);
    assert_eq!(limits.directory_jobs().get(), 256);
}

#[test]
fn limit_and_queue_at_each_range_end_start() {
    let top_jobs = *DIRECTORY_JOBS_RANGE.end();
    for (limit, queue) in [
        (*LIMIT_RANGE.start(), *QUEUE_RANGE.start()),
        (*LIMIT_RANGE.end(), *QUEUE_RANGE.end()),
        (*LIMIT_RANGE.start(), *QUEUE_RANGE.end()),
        (*LIMIT_RANGE.end(), *QUEUE_RANGE.start()),
    ] {
        let limits = VerificationLimits::new(Some(limit), queue, top_jobs, None);
        assert!(limits.is_ok(), "limit {limit}, queue {queue}");
    }
}

#[test]
fn one_above_each_range_end_stops_the_start() {
    assert_eq!(
        flag_refused(VerificationLimits::new(
            Some(*LIMIT_RANGE.end() + 1),
            DEFAULT_QUEUE,
            *DIRECTORY_JOBS_RANGE.end(),
            None
        )),
        "--max-concurrent-record-verifications"
    );
    assert_eq!(
        flag_refused(VerificationLimits::new(
            Some(1),
            *QUEUE_RANGE.end() + 1,
            *DIRECTORY_JOBS_RANGE.end(),
            None
        )),
        "--max-queued-record-verifications"
    );
    assert_eq!(
        flag_refused(VerificationLimits::new(
            Some(1),
            DEFAULT_QUEUE,
            *DIRECTORY_JOBS_RANGE.end() + 1,
            None
        )),
        "--max-directory-jobs"
    );
}

#[test]
fn zero_in_each_flag_stops_the_start() {
    assert_eq!(
        flag_refused(VerificationLimits::new(Some(0), 64, 256, None)),
        "--max-concurrent-record-verifications"
    );
    assert_eq!(
        flag_refused(VerificationLimits::new(Some(1), 0, 256, None)),
        "--max-queued-record-verifications"
    );
    assert_eq!(
        flag_refused(VerificationLimits::new(Some(1), 64, 0, None)),
        "--max-directory-jobs"
    );
}

#[test]
fn publish_job_bound_at_limit_plus_queue_stops_the_start() {
    assert_eq!(
        VerificationLimits::new(Some(4), 8, 12, None).unwrap_err(),
        VerificationLimitsError::JobsNotAboveLimitPlusQueue
    );
    assert_eq!(
        VerificationLimits::new(Some(4), 8, 11, None).unwrap_err(),
        VerificationLimitsError::JobsNotAboveLimitPlusQueue
    );
    assert!(VerificationLimits::new(Some(4), 8, 13, None).is_ok());
}

// The default job bound must leave room for the largest default limit and the
// default queue, or the default configuration would be refused at start.
const _: () = assert!(DEFAULT_DIRECTORY_JOBS > DEFAULT_LIMIT_CAP + DEFAULT_QUEUE);

#[test]
fn the_blocking_thread_cap_covers_both_job_bounds_and_the_sweep() {
    let (limit, queue) = (1, 1);
    // The pair check wants the job bound above the limit plus the queue, so the
    // smallest bound this pair accepts is one more than their sum.
    let smallest_jobs = limit + queue + 1;
    for jobs in [smallest_jobs, 256, *DIRECTORY_JOBS_RANGE.end()] {
        let limits = VerificationLimits::new(Some(limit), queue, jobs, None).unwrap();
        // One thread for each job of both classes, plus the intro expiry sweep.
        assert_eq!(
            limits.blocking_threads(),
            2 * usize::try_from(jobs).unwrap() + 1
        );
    }
}
