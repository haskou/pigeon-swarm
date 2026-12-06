// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal at process start: a refused target gets [`HardenError::TargetRefused`],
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

/// The clearance of this build hardens as before the refusal existed. It sets
/// the core limit of the whole process, so it takes the turn of the tests that
/// read that limit.
#[cfg(target_os = "linux")]
#[test]
fn a_cleared_target_hardens_as_before() {
    let _turn = super::tests::serial();
    assert_eq!(
        harden_after(crate::target_gate::clear_this_build()).expect("hardened"),
        super::Hardening::CoreDumpsDisabled
    );
}
