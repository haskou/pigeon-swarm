// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the record verification limit (PS-397, holder cases 51 and 52):
//! a zero stops the start naming its flag, the defaults are the recorded ones;
//! and the share of publishes per source prefix (PS-399, holder cases 14 to 16).

use std::num::NonZeroUsize;

use clap::Parser as _;

use super::Config;

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

#[test]
fn the_defaults_are_the_recorded_values() {
    let config = parse(&[]);
    assert_eq!(
        config.verification.max_concurrent_record_verifications,
        None
    );
    assert_eq!(config.verification.max_queued_record_verifications, 64);
    assert_eq!(config.verification.max_directory_jobs, 256);
    config.validate().unwrap();
}

#[test]
fn zero_limit_stops_the_start() {
    let message = parse(&["--max-concurrent-record-verifications", "0"])
        .validate()
        .unwrap_err();
    assert!(
        message.contains("--max-concurrent-record-verifications"),
        "{message}"
    );
}

#[test]
fn zero_queue_stops_the_start() {
    let message = parse(&["--max-queued-record-verifications", "0"])
        .validate()
        .unwrap_err();
    assert!(
        message.contains("--max-queued-record-verifications"),
        "{message}"
    );
}

#[test]
fn a_job_bound_that_does_not_exceed_the_limit_plus_the_queue_stops_the_start() {
    let message = parse(&[
        "--max-concurrent-record-verifications",
        "4",
        "--max-queued-record-verifications",
        "8",
        "--max-directory-jobs",
        "12",
    ])
    .validate()
    .unwrap_err();
    assert!(message.contains("--max-directory-jobs"), "{message}");
}

#[test]
fn a_limit_given_by_the_flag_is_used_instead_of_the_default() {
    let limits = parse(&["--max-concurrent-record-verifications", "3"])
        .verification_limits()
        .unwrap();
    assert_eq!(limits.limit().get(), 3);
}

fn cores(count: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(count)
}

#[test]
fn a_publish_share_of_zero_stops_the_start() {
    let message = parse(&["--max-concurrent-publishes-per-prefix", "0"])
        .validate()
        .unwrap_err();
    assert!(
        message.contains("--max-concurrent-publishes-per-prefix"),
        "{message}"
    );
}

#[test]
fn a_publish_share_above_the_global_limit_stops_the_start() {
    let with_share = |share: &str| {
        parse(&[
            "--max-concurrent-record-verifications",
            "4",
            "--max-concurrent-publishes-per-prefix",
            share,
        ])
    };
    // At the limit and one below it start; one above does not.
    with_share("4").validate().unwrap();
    with_share("3").validate().unwrap();
    let message = with_share("5").validate().unwrap_err();
    assert!(
        message.contains("--max-concurrent-record-verifications"),
        "{message}"
    );
}

#[test]
fn without_the_flag_the_share_is_the_smaller_of_the_default_and_the_global_limit() {
    for (limit, share) in [("1", 1), ("2", 2), ("3", 2), ("64", 2)] {
        let config = parse(&["--max-concurrent-record-verifications", limit]);
        config.validate().unwrap();
        assert_eq!(
            config.publish_share().unwrap().get(),
            share,
            "limit {limit}"
        );
    }
}

#[test]
fn the_default_share_follows_the_default_limit_of_a_one_core_machine() {
    // One core: the default limit is 1, so the default share is 1 and the node
    // starts (E13: a clamp, not a refusal).
    let config = parse(&[]);
    assert_eq!(
        config
            .verification
            .publish_share_for(cores(1))
            .unwrap()
            .get(),
        1
    );
    assert_eq!(
        config
            .verification
            .publish_share_for(cores(8))
            .unwrap()
            .get(),
        2
    );
    assert_eq!(
        config.verification.publish_share_for(None).unwrap().get(),
        1,
        "a machine that cannot say its cores has a limit of 1"
    );
}

#[test]
fn a_share_given_by_the_flag_is_used_instead_of_the_default() {
    let config = parse(&[
        "--max-concurrent-record-verifications",
        "8",
        "--max-concurrent-publishes-per-prefix",
        "5",
    ]);
    assert_eq!(config.publish_share().unwrap().get(), 5);
}
