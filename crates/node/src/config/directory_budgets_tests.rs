// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the byte budgets of `/pigeon/directory/0`: the recorded defaults,
//! the refusal that names its flag, and the prefix share (the ranges at both
//! ends are in `range_tests`).

use pigeon_proto::directory::limits::MAX_DIRECTORY_MESSAGE_BYTES;

use super::directory_budgets::{DirectoryBudgets, prefix_share_of};
use super::test_support::parse;

const MIB: u64 = 1024 * 1024;

#[test]
fn defaults_are_the_spec_row_values() {
    let config = parse(&[]);
    assert_eq!(config.directory_budgets.directory_read_budget_mib, 32);
    assert_eq!(config.directory_budgets.directory_response_budget_mib, 32);
    config.validate().unwrap();
    let budgets = config.directory_budgets().unwrap();
    assert_eq!(budgets.read_bytes(), 32 * MIB);
    assert_eq!(budgets.response_bytes(), 32 * MIB);
    // One largest request for each of the 472 directory streams the default
    // limits admit (118 connections x 4 streams): the budget holds all of them at
    // the same instant, with room for the 40 streams of 10 connections more.
    assert_eq!(config.max_incoming_connections, 118);
    assert_eq!(
        budgets.read_bytes() / MAX_DIRECTORY_MESSAGE_BYTES as u64,
        512
    );
    assert!(
        u64::from(config.max_incoming_connections) * u64::from(config.max_streams_per_connection)
            <= 512
    );
}

#[test]
fn a_budget_out_of_range_names_its_flag_and_its_range() {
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
