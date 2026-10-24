// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey limits of the node configuration (ADR 0014 section 2.7): the
//! user's defaults, the ranges, the pair checks, and the refusal to start with
//! a value outside them. Zero is refused everywhere.

use clap::Parser as _;

use super::{PrekeyLimits, PrekeyLimitsError};
use crate::config::Config;

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

fn out_of_range(flag: &'static str, min: u32, max: u32) -> PrekeyLimitsError {
    PrekeyLimitsError::OutOfRange { flag, min, max }
}

#[test]
fn the_defaults_are_the_users_values_of_2026_10_24() {
    let config = parse(&[]);
    config.validate().unwrap();
    let limits = config.prekey_limits().unwrap();
    assert_eq!(limits.requester_per_hour().get(), 10);
    assert_eq!(limits.requester_burst().get(), 5);
    assert_eq!(limits.target_per_hour().get(), 200);
    assert_eq!(limits.pool_size().get(), 100);
}

#[test]
fn the_values_are_set_by_flags() {
    let config = parse(&[
        "--prekey-requester-per-hour",
        "20",
        "--prekey-requester-burst",
        "8",
        "--prekey-target-per-hour",
        "400",
        "--max-one-time-prekeys-per-device",
        "50",
    ]);
    config.validate().unwrap();
    let limits = config.prekey_limits().unwrap();
    assert_eq!(
        (
            limits.requester_per_hour().get(),
            limits.requester_burst().get(),
            limits.target_per_hour().get(),
            limits.pool_size().get()
        ),
        (20, 8, 400, 50)
    );
}

#[test]
fn the_ends_of_every_range_are_valid() {
    PrekeyLimits::new(1, 1, 1, 1).unwrap();
    PrekeyLimits::new(60, 20, 1_000, 100).unwrap();
}

#[test]
fn zero_and_values_past_the_range_are_refused_naming_the_flag() {
    let cases: [(&str, &str, PrekeyLimitsError); 8] = [
        (
            "--prekey-requester-per-hour",
            "0",
            out_of_range("--prekey-requester-per-hour", 1, 60),
        ),
        (
            "--prekey-requester-per-hour",
            "61",
            out_of_range("--prekey-requester-per-hour", 1, 60),
        ),
        (
            "--prekey-requester-burst",
            "0",
            out_of_range("--prekey-requester-burst", 1, 20),
        ),
        (
            "--prekey-requester-burst",
            "21",
            out_of_range("--prekey-requester-burst", 1, 20),
        ),
        (
            "--prekey-target-per-hour",
            "0",
            out_of_range("--prekey-target-per-hour", 1, 1_000),
        ),
        (
            "--prekey-target-per-hour",
            "1001",
            out_of_range("--prekey-target-per-hour", 1, 1_000),
        ),
        (
            "--max-one-time-prekeys-per-device",
            "0",
            out_of_range("--max-one-time-prekeys-per-device", 1, 100),
        ),
        (
            "--max-one-time-prekeys-per-device",
            "101",
            out_of_range("--max-one-time-prekeys-per-device", 1, 100),
        ),
    ];
    for (flag, value, expected) in cases {
        let config = parse(&[flag, value]);
        assert_eq!(
            config.prekey_limits().unwrap_err(),
            expected,
            "{flag} {value}"
        );
        let message = config.validate().unwrap_err();
        assert!(message.contains(flag), "{message}");
    }
}

#[test]
fn a_burst_above_the_hourly_rate_is_refused() {
    let config = parse(&[
        "--prekey-requester-per-hour",
        "4",
        "--prekey-requester-burst",
        "5",
    ]);
    assert_eq!(
        config.prekey_limits().unwrap_err(),
        PrekeyLimitsError::BurstAboveRate
    );
    assert!(config.validate().is_err());
    // Equal is allowed.
    parse(&[
        "--prekey-requester-per-hour",
        "5",
        "--prekey-requester-burst",
        "5",
    ])
    .validate()
    .unwrap();
}

#[test]
fn a_target_limit_below_the_requester_rate_is_refused() {
    let config = parse(&[
        "--prekey-requester-per-hour",
        "30",
        "--prekey-target-per-hour",
        "29",
    ]);
    assert_eq!(
        config.prekey_limits().unwrap_err(),
        PrekeyLimitsError::TargetBelowRequester
    );
    assert!(config.validate().is_err());
    parse(&[
        "--prekey-requester-per-hour",
        "30",
        "--prekey-target-per-hour",
        "30",
    ])
    .validate()
    .unwrap();
}
