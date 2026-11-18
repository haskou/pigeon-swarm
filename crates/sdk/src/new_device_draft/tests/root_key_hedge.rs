// SPDX-License-Identifier: AGPL-3.0-only
//! Linking, on the new device, hedges the root key of its draft with the
//! account's seed (ADR 0013 section 3.2, row 3; card PS-284).
//! `crate::hedge_probe` explains how a clock before 1970 shows the hedge.

use pigeon_platform::monotonic::ManualMonotonicClock;

use super::{UnknownMemory, seed};
use crate::{
    hedge_probe::{PASSED_LINE, child_case, clock_before_1970, clock_in_2026, run_child},
    linking::{DeviceDrafter, ProvisionedSeed},
    new_device_draft::{DraftEnvironment, MemoryDrafter},
};

const CHILD_TEST: &str = "new_device_draft::tests::root_key_hedge::child";

fn drafter(wall_clock: Box<dyn pigeon_platform::clock::Clock>) -> MemoryDrafter {
    MemoryDrafter::new(
        "a password for the new device",
        DraftEnvironment::with_ports(
            Box::new(UnknownMemory),
            Box::new(ManualMonotonicClock::stopped()),
        )
        .with_hedge_probe_clock(wall_clock),
    )
    .expect("a password that can be set")
}

/// What the child does. Without a case it does nothing, so the plain run of the
/// test binary is not affected.
#[test]
fn child() {
    let Some(case) = child_case() else {
        return;
    };
    match case.as_str() {
        "draft-refuses-a-clock-before-1970" => {
            assert!(
                drafter(clock_before_1970())
                    .draft(&ProvisionedSeed::new(&seed()))
                    .is_err()
            );
        }
        "draft-accepts-a-clock-in-2026" => {
            assert!(
                drafter(clock_in_2026())
                    .draft(&ProvisionedSeed::new(&seed()))
                    .is_ok()
            );
        }
        other => panic!("unknown case {other}"),
    }
    println!("{PASSED_LINE}");
}

/// A clock before 1970 is refused only by the hedged derivation, so a draft
/// that fails on it did call `create_password_only_with_seed`.
#[test]
fn the_draft_of_a_new_device_hedges_its_root_key_with_the_seed() {
    run_child(CHILD_TEST, "draft-refuses-a-clock-before-1970");
}

/// The control of the test above: the same draft succeeds with a normal clock.
#[test]
fn a_draft_is_made_when_the_hedge_clock_is_sound() {
    run_child(CHILD_TEST, "draft-accepts-a-clock-in-2026");
}
