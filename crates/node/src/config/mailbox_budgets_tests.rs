// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the byte budgets of `/pigeon/mailbox/1`: the recorded
//! defaults, the refusal that names its flag and the prefix share (the ranges
//! at both ends are in `range_tests`).

use pigeon_proto::mailbox_v1::limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

use super::mailbox_budgets::MailboxBudgets;
use super::test_support::parse;

const MIB: u64 = 1024 * 1024;

#[test]
fn defaults_are_the_spec_row_values() {
    let config = parse(&[]);
    assert_eq!(config.mailbox_budgets.mailbox_read_budget_mib, 128);
    assert_eq!(config.mailbox_budgets.mailbox_response_budget_mib, 128);
    config.validate().unwrap();
    let budgets = config.mailbox_budgets().unwrap();
    assert_eq!(budgets.read_bytes(), 128 * MIB);
    assert_eq!(budgets.response_bytes(), 128 * MIB);
    // About one largest request for each of the 512 mailbox streams the default
    // limits admit (128 connections x 4 streams): 511 of them fit, the 512th at
    // the same instant does not.
    assert_eq!(config.max_incoming_connections, 128);
    assert_eq!(config.streams_per_connection_cap(), 4);
    assert_eq!(budgets.read_bytes() / MAX_REQUEST_BYTES as u64, 511);
}

#[test]
fn a_budget_below_one_largest_request_or_answer_is_refused() {
    // The range starts where one largest message fits, and not before.
    assert!(MIB >= MAX_REQUEST_BYTES as u64);
    assert!(MIB < MAX_RESPONSE_BYTES as u64 && 2 * MIB >= MAX_RESPONSE_BYTES as u64);
    assert_eq!(
        MailboxBudgets::new(0, 128).unwrap_err().to_string(),
        "--mailbox-read-budget-mib must be 1 to 1024"
    );
    assert_eq!(
        MailboxBudgets::new(128, 1).unwrap_err().to_string(),
        "--mailbox-response-budget-mib must be 2 to 1024"
    );
}

#[test]
fn the_prefix_share_is_an_eighth_floored_at_one_largest_answer() {
    let largest = MAX_RESPONSE_BYTES as u64;
    let share = |response_mib| {
        MailboxBudgets::new(128, response_mib)
            .unwrap()
            .response_prefix_share_bytes()
    };
    // An eighth at the default and at the ceiling.
    assert_eq!(share(128), 16 * MIB);
    assert_eq!(share(1_024), 128 * MIB);
    // Floored at one largest answer: 2 MiB / 8 is 256 KiB, below it.
    assert_eq!(share(2), largest);
    assert_eq!(share(8), largest);
    // Never above the budget.
    assert!(share(2) <= 2 * MIB);
    // At 16 MiB the eighth (2 MiB) is above the floor and wins.
    assert_eq!(share(16), 2 * MIB);
}
