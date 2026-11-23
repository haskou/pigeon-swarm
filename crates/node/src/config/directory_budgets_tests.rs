// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the byte budgets of `/pigeon/directory/0` (PS-1215, holder
//! SL-HOLD-PS1215 P5 and P6): the recorded defaults, the ranges at both ends, the
//! refusal that names its flag, the prefix share and the start-up refusal of
//! zero.

use clap::Parser as _;
use pigeon_net::directory::MAX_DIRECTORY_MESSAGE_BYTES;

use super::{
    Config,
    directory_budgets::{DirectoryBudgets, prefix_share_of},
};

const MIB: u64 = 1024 * 1024;

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

#[test]
fn defaults_are_the_spec_row_values() {
    let config = parse(&[]);
    assert_eq!(config.directory_budgets.directory_read_budget_mib, 32);
    assert_eq!(config.directory_budgets.directory_response_budget_mib, 32);
    config.validate().unwrap();
    let budgets = config.directory_budgets().unwrap();
    assert_eq!(budgets.read_bytes(), 32 * MIB);
    assert_eq!(budgets.response_bytes(), 32 * MIB);
    // One largest request for each of the 512 directory streams the default
    // limits admit (128 connections x 4 streams): the budget holds all of them at
    // the same instant.
    assert_eq!(config.max_incoming_connections, 128);
    assert_eq!(
        budgets.read_bytes() / MAX_DIRECTORY_MESSAGE_BYTES as u64,
        u64::from(config.max_incoming_connections) * u64::from(config.max_streams_per_connection)
    );
}

/// Each flag with its range: the flag, the least and the greatest valid value.
const RANGES: [(&str, u32, u32); 2] = [
    ("--directory-read-budget-mib", 1, 1_024),
    ("--directory-response-budget-mib", 1, 1_024),
];

#[test]
fn every_flag_accepts_both_ends_of_its_range() {
    for (flag, least, greatest) in RANGES {
        for value in [least, greatest] {
            parse(&[flag, &value.to_string()])
                .validate()
                .unwrap_or_else(|message| panic!("{flag} {value}: {message}"));
        }
    }
}

#[test]
fn a_zero_or_too_large_budget_stops_the_node_at_startup_and_names_its_flag() {
    for (flag, _, greatest) in RANGES {
        for value in [0, greatest + 1] {
            let message = parse(&[flag, &value.to_string()]).validate().unwrap_err();
            assert!(message.contains(flag), "{flag} {value}: {message}");
        }
    }
    assert_eq!(
        DirectoryBudgets::new(0, 32).unwrap_err().to_string(),
        "--directory-read-budget-mib must be 1 to 1024"
    );
    assert_eq!(
        DirectoryBudgets::new(32, 1_025).unwrap_err().to_string(),
        "--directory-response-budget-mib must be 1 to 1024"
    );
}

#[test]
fn the_least_budget_holds_one_largest_message() {
    // The range starts where one largest message fits, and not before.
    assert!(MIB >= MAX_DIRECTORY_MESSAGE_BYTES as u64);
    let least = DirectoryBudgets::new(1, 1).unwrap();
    assert!(least.read_bytes() >= MAX_DIRECTORY_MESSAGE_BYTES as u64);
    assert!(least.response_bytes() >= MAX_DIRECTORY_MESSAGE_BYTES as u64);
}

#[test]
fn the_prefix_share_is_an_eighth_floored_at_one_largest_answer_and_capped_at_the_budget() {
    let largest = MAX_DIRECTORY_MESSAGE_BYTES as u64;
    let share = |response_mib| {
        DirectoryBudgets::new(32, response_mib)
            .unwrap()
            .response_prefix_share_bytes()
    };
    // An eighth at the default, at the ceiling and at the floor of the range.
    assert_eq!(share(32), 4 * MIB);
    assert_eq!(share(1_024), 128 * MIB);
    assert_eq!(share(1), MIB / 8);
    // The rule itself, below what a validated budget reaches: floored at one
    // largest answer, and never above the budget.
    assert_eq!(prefix_share_of(8 * largest), largest);
    assert_eq!(prefix_share_of(largest), largest);
    assert_eq!(prefix_share_of(16 * largest), 2 * largest);
    assert_eq!(prefix_share_of(largest / 2), largest / 2);
}

#[test]
fn the_flags_have_their_environment_variables() {
    let command = <Config as clap::CommandFactory>::command();
    for (flag, _, _) in RANGES {
        let name = flag.trim_start_matches("--");
        let argument = command
            .get_arguments()
            .find(|argument| argument.get_long() == Some(name))
            .unwrap_or_else(|| panic!("{flag} is not defined"));
        let expected = format!("PIGEON_{}", name.to_uppercase().replace('-', "_"));
        assert_eq!(
            argument.get_env().and_then(|env| env.to_str()),
            Some(expected.as_str()),
            "{flag}"
        );
    }
}
