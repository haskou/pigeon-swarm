// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal at process start (card PS-1469, holder note
//! SL-HOLD-M15-UNIX): a refused target gets [`HardenError::TargetRefused`],
//! which `pigeon-cli`, `pigeon-node` and the client print and exit on before
//! anything else runs.
//!
//! Driven through the seam `harden_after`, which takes the clearance
//! [`harden_process`](super::harden_process) reads from
//! `target_gate::clear_this_build`, so the refusal runs natively on Linux.

use super::{HardenError, harden_after};
use crate::target_gate::TargetRefused;

#[test]
fn a_refused_target_is_the_typed_hardening_refusal() {
    assert!(matches!(
        harden_after(Err(TargetRefused)),
        Err(HardenError::TargetRefused(TargetRefused))
    ));
}

/// The hardening refusal prints the line of the target refusal and nothing
/// else: no "cannot disable core dumps" prefix, no path.
#[test]
fn the_hardening_refusal_prints_the_line_of_the_target_refusal() {
    assert_eq!(
        HardenError::TargetRefused(TargetRefused).to_string(),
        TargetRefused.to_string()
    );
}

/// The clearance of this build hardens as before the refusal existed.
#[cfg(target_os = "linux")]
#[test]
fn a_cleared_target_hardens_as_before() {
    assert_eq!(
        harden_after(crate::target_gate::clear_this_build()).expect("hardened"),
        super::Hardening::CoreDumpsDisabled
    );
}
