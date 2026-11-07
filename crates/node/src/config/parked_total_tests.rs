// SPDX-License-Identifier: AGPL-3.0-only
//! The validation of `--max-parked-request-buckets` (PS-222, holder
//! SL-HOLD-PS222): the floor is the incoming total, the ceiling is 262144, and
//! each refusal names its flag.

use clap::Parser as _;

use super::{Config, MAX_PARKED_REQUEST_BUCKETS_CAP};

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

#[test]
fn a_parked_total_equal_to_the_incoming_total_is_accepted() {
    let config = parse(&[
        "--max-incoming-connections",
        "700",
        "--max-parked-request-buckets",
        "700",
    ]);
    config.validate().unwrap();
}

#[test]
fn a_parked_total_below_the_incoming_total_is_refused_naming_its_flag() {
    let config = parse(&[
        "--max-incoming-connections",
        "700",
        "--max-parked-request-buckets",
        "699",
    ]);
    let message = config.validate().unwrap_err();
    assert!(
        message.contains("--max-parked-request-buckets"),
        "{message}"
    );
    assert!(message.contains("--max-incoming-connections"), "{message}");
}

#[test]
fn a_parked_total_of_zero_is_refused_naming_its_flag() {
    let message = parse(&["--max-parked-request-buckets", "0"])
        .validate()
        .unwrap_err();
    assert!(
        message.contains("--max-parked-request-buckets"),
        "{message}"
    );
}

#[test]
fn a_parked_total_at_the_ceiling_is_accepted() {
    assert_eq!(MAX_PARKED_REQUEST_BUCKETS_CAP, 262_144);
    parse(&["--max-parked-request-buckets", "262144"])
        .validate()
        .unwrap();
}

#[test]
fn a_parked_total_above_the_ceiling_is_refused_naming_its_flag() {
    let message = parse(&["--max-parked-request-buckets", "262145"])
        .validate()
        .unwrap_err();
    assert!(
        message.contains("--max-parked-request-buckets must not exceed 262144"),
        "{message}"
    );
}

#[test]
fn the_parking_limits_take_their_total_from_the_parked_flag_not_the_incoming_total() {
    let config = parse(&[
        "--max-incoming-connections",
        "100",
        "--max-incoming-per-prefix",
        "9",
        "--max-parked-request-buckets",
        "5000",
    ]);
    config.validate().unwrap();
    let limits = config.parking_limits();
    assert_eq!((limits.per_prefix, limits.total), (9, 5000));
}
