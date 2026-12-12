// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the port range: the default, the bounds at, one below and one
//! above each end, the pair whose start is above its end, and the environment
//! variables.

use clap::CommandFactory as _;

use super::{Config, PortRange, PortRangeError, test_support::parse};

/// The refusal of `--port-range-start start --port-range-end end`.
fn refusal(start: &str, end: &str) -> String {
    parse(&["--port-range-start", start, "--port-range-end", end])
        .validate()
        .unwrap_err()
}

fn accepted(start: &str, end: &str) -> PortRange {
    let config = parse(&["--port-range-start", start, "--port-range-end", end]);
    config.validate().unwrap();
    config.port_range().unwrap()
}

#[test]
fn the_default_range_passes_validation_and_holds_830_ports() {
    let config = parse(&[]);
    config.validate().unwrap();
    assert_eq!(config.port_range.port_range_start, 29_169);
    assert_eq!(config.port_range.port_range_end, 29_998);
    let range = config.port_range().unwrap();
    assert_eq!((range.start(), range.end()), (29_169, 29_998));
    assert_eq!(range.end() - range.start() + 1, 830);
}

#[test]
fn the_default_range_lies_below_every_ephemeral_range() {
    // Linux 32768 to 60999, the IANA dynamic range 49152 to 65535: 32768 is the lowest start of
    // both, so a range that ends below it is clear of both.
    let range = parse(&[]).port_range().unwrap();
    assert!(range.end() < 32_768);
}

#[test]
fn the_start_is_accepted_at_both_bounds_and_refused_one_outside() {
    assert_eq!(accepted("1024", "65535").start(), 1_024);
    assert_eq!(accepted("65535", "65535").start(), 65_535);
    for start in ["0", "1023", "65536"] {
        assert_eq!(
            refusal(start, "65535"),
            "--port-range-start must be 1024 to 65535",
            "start {start}"
        );
    }
}

#[test]
fn the_end_is_accepted_at_both_bounds_and_refused_one_outside() {
    assert_eq!(accepted("1024", "1024").end(), 1_024);
    assert_eq!(accepted("1024", "65535").end(), 65_535);
    for end in ["0", "1023", "65536"] {
        assert_eq!(
            refusal("1024", end),
            "--port-range-end must be 1024 to 65535",
            "end {end}"
        );
    }
}

#[test]
fn a_start_above_the_end_is_refused_naming_both_flags_and_equal_ends_are_accepted() {
    assert_eq!(
        refusal("30000", "29999"),
        "--port-range-start (30000) must not be above --port-range-end (29999)"
    );
    let single = accepted("30000", "30000");
    assert_eq!((single.start(), single.end()), (30_000, 30_000));
}

#[test]
fn a_range_that_overlaps_an_operating_system_range_is_accepted() {
    // The node cannot read every operating system's range; the guide says why
    // an operator avoids the overlap.
    assert!(
        parse(&["--port-range-start", "32768", "--port-range-end", "60999"])
            .validate()
            .is_ok()
    );
}

#[test]
fn the_range_type_names_the_flag_that_is_out_of_range() {
    assert_eq!(
        PortRange::new(1_023, 2_000).unwrap_err(),
        PortRangeError::OutOfRange {
            flag: "--port-range-start",
            min: 1_024,
            max: 65_535
        }
    );
    assert_eq!(
        PortRange::new(2_000, 65_536).unwrap_err(),
        PortRangeError::OutOfRange {
            flag: "--port-range-end",
            min: 1_024,
            max: 65_535
        }
    );
}

#[test]
fn the_flags_have_their_environment_variables() {
    let command = Config::command();
    for (flag, variable) in [
        ("port-range-start", "PIGEON_PORT_RANGE_START"),
        ("port-range-end", "PIGEON_PORT_RANGE_END"),
    ] {
        let argument = command
            .get_arguments()
            .find(|argument| argument.get_long() == Some(flag))
            .unwrap_or_else(|| panic!("--{flag} is not defined"));
        assert_eq!(
            argument.get_env().and_then(|env| env.to_str()),
            Some(variable)
        );
    }
}
