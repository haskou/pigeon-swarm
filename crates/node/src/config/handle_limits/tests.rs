// SPDX-License-Identifier: AGPL-3.0-only
//! The help texts of the handle flags print the ranges and the record size
//! from the constants that the checks use, so a changed cap changes the help.

use clap::CommandFactory as _;
use pigeon_proto::handle_entry::MAX_HANDLE_ENTRY_ENCODED;

use super::{
    RECORDS_PER_ACCOUNT_RANGE, SHARE_PERCENT_RANGE, clock_skew_range, full_handle_key_range,
    name_key_range, range_text,
};
use crate::config::Config;

fn help_of(flag: &str) -> String {
    Config::command()
        .get_arguments()
        .find(|argument| argument.get_long() == Some(flag))
        .unwrap_or_else(|| panic!("{flag} is not defined"))
        .get_help()
        .unwrap_or_else(|| panic!("{flag} has no help"))
        .to_string()
}

#[test]
fn a_range_is_written_as_low_to_high() {
    assert_eq!(range_text(&(2..=8)), "2 to 8");
}

#[test]
fn every_handle_flag_names_the_range_of_its_check_in_its_help() {
    let flags = [
        ("max-clock-skew-secs", clock_skew_range()),
        (
            "max-handle-accounts-per-full-handle-key",
            full_handle_key_range(),
        ),
        ("max-handle-accounts-per-name-key", name_key_range()),
        ("max-handle-records-per-account", RECORDS_PER_ACCOUNT_RANGE),
        ("max-handle-share-percent", SHARE_PERCENT_RANGE),
    ];
    for (flag, range) in flags {
        let help = help_of(flag);
        let expected = range_text(&range);
        assert!(help.contains(&expected), "{flag}: {help}");
    }
}

#[test]
fn the_share_help_names_the_largest_record_from_its_constant() {
    let help = help_of("max-handle-share-percent");
    assert!(
        help.contains(&format!("{MAX_HANDLE_ENTRY_ENCODED} bytes")),
        "{help}"
    );
}
