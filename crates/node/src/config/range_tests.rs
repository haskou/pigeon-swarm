// SPDX-License-Identifier: AGPL-3.0-only
//! The flags that take a range, as one table over the flag sets of the
//! directory budgets, the mailbox byte budgets and the mailbox job classes:
//! both ends of the range are accepted, one step outside it stops the node at
//! startup with a refusal that names the flag, and each flag has its
//! environment variable.

use clap::CommandFactory as _;

use super::Config;
use super::test_support::parse;

/// Each flag with its range: the flag, the least and the greatest valid value.
const RANGES: [(&str, u32, u32); 9] = [
    // The directory budgets.
    ("--directory-read-budget-mib", 1, 1_024),
    ("--directory-response-budget-mib", 1, 1_024),
    // The mailbox byte budgets: the response budget starts where one largest
    // answer fits.
    ("--mailbox-read-budget-mib", 1, 1_024),
    ("--mailbox-response-budget-mib", 2, 1_024),
    // The mailbox job classes and the `Register` rate.
    ("--max-mailbox-register-jobs", 1, 256),
    ("--max-mailbox-write-jobs", 1, 512),
    ("--max-mailbox-read-jobs", 1, 512),
    ("--register-burst-per-prefix", 1, 1_024),
    ("--registers-per-hour-per-prefix", 1, 3_600),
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
fn every_flag_refuses_zero_and_one_outside_its_range_naming_the_flag() {
    for (flag, least, greatest) in RANGES {
        let mut refused = [0, least - 1, greatest + 1].to_vec();
        refused.dedup();
        for value in refused {
            let message = parse(&[flag, &value.to_string()]).validate().unwrap_err();
            assert!(message.contains(flag), "{flag} {value}: {message}");
        }
    }
}

#[test]
fn the_flags_have_their_environment_variables() {
    let command = Config::command();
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
