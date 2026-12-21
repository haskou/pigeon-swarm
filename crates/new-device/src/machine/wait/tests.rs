// SPDX-License-Identifier: AGPL-3.0-only
//! When the wait ends before any verdict (ADR 0025 section 9.10): the cancel
//! and the cap, each alone, and the cancel named first.

use std::time::Duration;

use super::wait_cut_off;
use crate::{machine::WipeReason, timers::NEW_DEVICE_WAIT};

const ONE: Duration = Duration::from_nanos(1);

#[test]
fn a_cancel_ends_the_wait_before_the_cap_and_is_named_before_it() {
    assert_eq!(
        wait_cut_off(true, Duration::ZERO),
        Some(WipeReason::Cancelled)
    );
    assert_eq!(
        wait_cut_off(true, NEW_DEVICE_WAIT.saturating_sub(ONE)),
        Some(WipeReason::Cancelled)
    );
    assert_eq!(
        wait_cut_off(true, NEW_DEVICE_WAIT),
        Some(WipeReason::Cancelled)
    );
}

#[test]
fn the_cap_ends_the_wait_without_a_cancel_and_not_a_moment_before() {
    assert_eq!(
        wait_cut_off(false, NEW_DEVICE_WAIT),
        Some(WipeReason::Deadline)
    );
    assert_eq!(
        wait_cut_off(false, NEW_DEVICE_WAIT + ONE),
        Some(WipeReason::Deadline)
    );
    assert_eq!(
        wait_cut_off(false, NEW_DEVICE_WAIT.saturating_sub(ONE)),
        None
    );
    assert_eq!(wait_cut_off(false, Duration::ZERO), None);
}
