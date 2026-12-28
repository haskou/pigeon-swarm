// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the mailbox job classes and of the `Register` rate: the
//! recorded defaults and the one blocking-thread sum (the ranges are in
//! `range_tests`).

use super::mailbox_jobs::{
    MailboxJobLimits, READ_SLOT_BYTES, REGISTER_SLOT_BYTES, WRITE_SLOT_BYTES,
};
use super::test_support::parse;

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
fn each_private_network_adds_the_blocking_threads_of_its_sweep_and_of_its_member_look() {
    for (networks, threads) in [("0a", 595), ("0a,0b,0c", 599)] {
        let config = parse(&["--private-network", networks]);
        assert_eq!(config.blocking_threads().unwrap(), threads, "{networks}");
    }
}

/// 16 reads of stored objects, and one thread each for the write of an object that is fetched and
/// for the look for orders of the owner: once for the node, however many networks it has.
#[test]
fn a_node_that_stores_objects_has_eighteen_more_blocking_threads() {
    let cap = ["--data-plane-store-cap", "1048576"];
    for (networks, threads) in [(&[][..], 611), (&["--private-network", "0a,0b,0c"], 617)] {
        let config = parse(&[&cap[..], networks].concat());
        assert_eq!(config.blocking_threads().unwrap(), threads, "{networks:?}");
    }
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
