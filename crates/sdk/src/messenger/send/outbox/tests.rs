// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of an address between two failed sends or before the first try of an
//! acknowledgement, and the custodian a card address names. The
//! resend itself, with real nodes and real profiles, is under
//! `crates/libp2p-client/tests/it/outbox/`.

use super::{OutboxPacing, ResendReport, peer_id_bytes};

const LONGEST: u64 = 960_000;

#[test]
fn an_address_with_no_failure_is_due() {
    let pacing = OutboxPacing::new();

    assert!(pacing.is_due("a", 1_000, LONGEST));
    assert_eq!(pacing.failures("a"), 0);
}

#[test]
fn an_address_waits_until_its_due_time_and_not_longer() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 2, 61_000);

    assert!(!pacing.is_due("a", 60_999, LONGEST));
    assert!(pacing.is_due("a", 61_000, LONGEST));
    assert_eq!(pacing.failures("a"), 2);
}

#[test]
fn a_hold_delays_an_address_with_no_failure_and_keeps_its_count() {
    let pacing = OutboxPacing::new();
    pacing.hold_until("a", 31_000);

    assert!(!pacing.is_due("a", 30_999, LONGEST));
    assert!(pacing.is_due("a", 31_000, LONGEST));
    assert_eq!(pacing.failures("a"), 0);
}

#[test]
fn a_hold_never_shortens_a_later_wait_and_keeps_the_failures() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 3, 90_000);
    pacing.hold_until("a", 31_000);

    assert!(!pacing.is_due("a", 89_999, LONGEST));
    assert_eq!(pacing.failures("a"), 3);

    pacing.hold_until("a", 120_000);
    assert!(!pacing.is_due("a", 119_999, LONGEST));
    assert!(pacing.is_due("a", 120_000, LONGEST));
}

#[test]
fn the_wait_of_one_address_is_not_the_wait_of_another() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 1, 61_000);

    assert!(pacing.is_due("b", 1_000, LONGEST));
}

#[test]
fn a_clock_that_moved_back_leaves_no_address_waiting_for_ever() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 9, 10_000_000);

    assert!(!pacing.is_due("a", 10_000_000 - LONGEST, LONGEST));
    assert!(pacing.is_due("a", 10_000_000 - LONGEST - 1, LONGEST));
}

#[test]
fn a_cleared_address_is_due_again() {
    let pacing = OutboxPacing::new();
    pacing.failed("a", 3, 61_000);
    pacing.cleared("a");

    assert!(pacing.is_due("a", 1_000, LONGEST));
    assert_eq!(pacing.failures("a"), 0);
}

#[test]
fn an_address_that_is_not_a_node_address_names_no_custodian() {
    assert_eq!(peer_id_bytes("not an address"), None);
    assert_eq!(peer_id_bytes("/ip4/127.0.0.1/tcp/4001"), None);
}

#[test]
fn a_fresh_report_counts_nothing() {
    let report = ResendReport::default();

    assert_eq!(
        (
            report.sent(),
            report.still_queued(),
            report.failed(),
            report.dropped()
        ),
        (0, 0, 0, 0)
    );
}
