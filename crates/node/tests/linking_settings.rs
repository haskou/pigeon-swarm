// SPDX-License-Identifier: AGPL-3.0-only
//! The two settings of the publish rate of `PublishLinkingBundle` (card PS-616,
//! SL-T610 case B7, ADR 0025 section 2.6.6): `--linking-publish-per-hour` 1 to
//! 60 and `--linking-publish-burst` 1 to 20, the burst at most the hourly rate,
//! an unknown flag refused. A value out of range is refused by
//! [`Config::validate`], which the binary calls before it opens anything (the
//! binary itself is run in `startup.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser as _;
use pigeon_node::config::Config;

/// The configuration of `flags` after the minimal valid command line.
fn parse(flags: &[&str]) -> Result<Config, clap::Error> {
    let mut args = vec!["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    args.extend_from_slice(flags);
    Config::try_parse_from(args)
}

/// `Ok` when the flags parse and validate, the refusal text otherwise.
fn check(flags: &[&str]) -> Result<(), String> {
    let config = parse(flags).map_err(|error| error.to_string())?;
    config.validate()
}

#[test]
fn the_defaults_are_ten_per_hour_with_a_burst_of_five() {
    let config = parse(&[]).unwrap();
    config.validate().unwrap();
    let rate = config.linking_publish_rate().unwrap();
    assert_eq!((rate.per_hour(), rate.burst()), (10, 5));
}

#[test]
fn the_hourly_rate_is_refused_at_zero_and_above_sixty() {
    for (value, accepted) in [("0", false), ("1", true), ("60", true), ("61", false)] {
        let result = check(&[
            "--linking-publish-per-hour",
            value,
            "--linking-publish-burst",
            "1",
        ]);
        assert_eq!(result.is_ok(), accepted, "per hour {value}: {result:?}");
        if let Err(message) = result {
            assert!(message.contains("--linking-publish-per-hour"), "{message}");
        }
    }
}

#[test]
fn the_burst_is_refused_at_zero_and_above_twenty() {
    for (value, accepted) in [("0", false), ("1", true), ("20", true), ("21", false)] {
        let result = check(&[
            "--linking-publish-per-hour",
            "60",
            "--linking-publish-burst",
            value,
        ]);
        assert_eq!(result.is_ok(), accepted, "burst {value}: {result:?}");
        if let Err(message) = result {
            assert!(message.contains("--linking-publish-burst"), "{message}");
        }
    }
}

#[test]
fn the_burst_may_equal_the_hourly_rate_and_not_exceed_it() {
    assert_eq!(
        check(&[
            "--linking-publish-per-hour",
            "7",
            "--linking-publish-burst",
            "7"
        ]),
        Ok(())
    );
    let message = check(&[
        "--linking-publish-per-hour",
        "7",
        "--linking-publish-burst",
        "8",
    ])
    .unwrap_err();
    assert!(message.contains("--linking-publish-burst"), "{message}");
}

#[test]
fn a_default_burst_above_a_lowered_hourly_rate_is_refused() {
    // The burst keeps its default of 5: an hourly rate of 4 leaves it above.
    let message = check(&["--linking-publish-per-hour", "4"]).unwrap_err();
    assert!(message.contains("--linking-publish-burst"), "{message}");
}

#[test]
fn a_value_that_is_not_a_number_is_refused() {
    for value in ["", "ten", "-1", "1.5", "99999999999999999999"] {
        assert!(
            parse(&["--linking-publish-per-hour", value]).is_err(),
            "per hour {value:?}"
        );
        assert!(
            parse(&["--linking-publish-burst", value]).is_err(),
            "burst {value:?}"
        );
    }
}

#[test]
fn an_unknown_linking_flag_is_refused() {
    for flag in [
        "--linking-publish-per-day",
        "--linking-publish-rate",
        "--linking-max-live",
        "--linking-publish-bursts",
    ] {
        let error = parse(&[flag, "5"]).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::UnknownArgument,
            "{flag}"
        );
    }
}
