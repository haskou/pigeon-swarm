// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the mailbox job classes and of the `Register` rate (holder
//! SL-HOLD-PS597, case C8): the recorded defaults, the ranges at both ends, the
//! refusal that names its flag, and the one blocking-thread sum.

use clap::Parser as _;

use super::{
    Config,
    mailbox_jobs::{MailboxJobLimits, READ_SLOT_BYTES, REGISTER_SLOT_BYTES, WRITE_SLOT_BYTES},
};

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

#[test]
fn the_defaults_are_the_recorded_values() {
    let config = parse(&[]);
    let args = &config.mailbox_jobs;
    assert_eq!(args.max_mailbox_register_jobs, 16);
    assert_eq!(args.max_mailbox_write_jobs, 32);
    assert_eq!(args.max_mailbox_read_jobs, 32);
    assert_eq!(args.register_burst_per_prefix, 64);
    assert_eq!(args.registers_per_hour_per_prefix, 60);
    config.validate().unwrap();
    let rate = config.register_rate().unwrap();
    assert_eq!((rate.burst(), rate.per_hour()), (64, 60));
}

/// Each flag with its range: the flag, the least and the greatest valid value.
const RANGES: [(&str, u32, u32); 5] = [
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
            let config = parse(&[flag, &value.to_string()]);
            config
                .validate()
                .unwrap_or_else(|message| panic!("{flag} {value}: {message}"));
        }
    }
}

#[test]
fn every_flag_refuses_zero_and_one_above_its_range_naming_the_flag() {
    for (flag, _, greatest) in RANGES {
        for value in [0, greatest + 1] {
            let message = parse(&[flag, &value.to_string()]).validate().unwrap_err();
            assert!(message.contains(flag), "{flag} {value}: {message}");
        }
    }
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

#[test]
fn the_blocking_threads_at_the_defaults_are_five_hundred_and_ninety_three() {
    // 2 x 256 directory jobs + 16 + 32 + 32 mailbox jobs + 1 sweep.
    assert_eq!(parse(&[]).blocking_threads().unwrap(), 593);
}

#[test]
fn the_blocking_threads_follow_every_bound_of_another_set() {
    let config = parse(&[
        "--max-directory-jobs",
        "300",
        "--max-mailbox-register-jobs",
        "1",
        "--max-mailbox-write-jobs",
        "5",
        "--max-mailbox-read-jobs",
        "7",
    ]);
    // 2 x 300 + 1 + 5 + 7 + 1.
    assert_eq!(config.blocking_threads().unwrap(), 614);
}

#[test]
fn a_mailbox_bound_that_is_out_of_range_stops_the_runtime_from_being_sized() {
    let message = parse(&["--max-mailbox-read-jobs", "0"])
        .blocking_threads()
        .unwrap_err();
    assert!(message.contains("--max-mailbox-read-jobs"), "{message}");
}

#[test]
fn the_memory_of_the_jobs_in_flight_is_about_64_mib_at_the_defaults_and_1_gib_at_the_ceilings() {
    const MIB: u64 = 1024 * 1024;
    let defaults = MailboxJobLimits::new(16, 32, 32).unwrap();
    let at_defaults = defaults.memory_bound_bytes();
    assert!(
        (64 * MIB..66 * MIB).contains(&at_defaults),
        "{at_defaults} bytes at the defaults"
    );
    let ceilings = MailboxJobLimits::new(256, 512, 512).unwrap();
    let at_ceilings = ceilings.memory_bound_bytes();
    assert!(
        (1024 * MIB..1030 * MIB).contains(&at_ceilings),
        "{at_ceilings} bytes at the ceilings"
    );
}

#[test]
fn the_largest_slot_of_each_class_is_the_pair_the_module_names() {
    // `ReadIntro` (a small request, up to 1 MiB of blobs back) and `Get` are the
    // large slots; a `Register` slot is a few hundred bytes.
    const { assert!(REGISTER_SLOT_BYTES < 1024, "a Register slot is under 1 KiB") };
    for (class, bytes) in [("write", WRITE_SLOT_BYTES), ("read", READ_SLOT_BYTES)] {
        assert!(
            (1024 * 1024..1024 * 1024 + 16 * 1024).contains(&bytes),
            "{class}: {bytes}"
        );
    }
}
