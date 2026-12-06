// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 1 and 2 of the macOS hardening as a pure judgement over the two readings, on every host:
//! a relaxed integrity protection cannot be produced in a test, so its refusal is proved here.

use std::io;

use super::{HardenError, guard_port_outcome, judge_debugger_protection};

#[test]
fn a_hardened_binary_on_a_restricting_machine_passes() {
    judge_debugger_protection(Ok(true), Ok(true)).expect("kept out");
}

#[test]
fn a_binary_without_the_hardened_runtime_is_refused_whatever_the_machine() {
    for restricts in [true, false] {
        assert!(matches!(
            judge_debugger_protection(Ok(false), Ok(restricts)),
            Err(HardenError::NotHardenedRuntime)
        ));
    }
}

#[test]
fn a_relaxed_integrity_protection_is_refused() {
    assert!(matches!(
        judge_debugger_protection(Ok(true), Ok(false)),
        Err(HardenError::DebuggingNotRestricted)
    ));
}

/// A reading that failed is the error of its call, never a pass.
#[test]
fn a_reading_that_failed_names_its_call() {
    let failed = judge_debugger_protection(Err(io::Error::other("refused")), Ok(true));
    assert!(matches!(
        failed,
        Err(HardenError::SystemCall {
            step: "csops(CS_OPS_STATUS)",
            ..
        })
    ));
    let failed = judge_debugger_protection(Ok(true), Err(io::Error::other("refused")));
    assert!(matches!(
        failed,
        Err(HardenError::SystemCall {
            step: "csr_get_active_config",
            ..
        })
    ));
}

/// The two refusals print one fixed line each: no path, no secret.
#[test]
fn the_refusals_are_fixed_lines() {
    assert_eq!(
        HardenError::NotHardenedRuntime.to_string(),
        "this macOS build is not signed with the hardened runtime (codesign -s - -o runtime): another process of the same user could read its memory"
    );
    assert_eq!(
        HardenError::DebuggingNotRestricted.to_string(),
        "System Integrity Protection is not in its default state on this Mac, so the hardened runtime does not keep debuggers out"
    );
}

/// Step 6: the guard port passes only on `Ok` (`pigeon_darwin` answers `Ok` for a port installed
/// now or by an earlier hardening), and every error is the error of its call, whatever its kind:
/// no kind of error stands for "installed" (an `AlreadyExists` that once passed was also the
/// answer after a failed install).
#[test]
fn the_guard_port_passes_only_when_it_is_installed() {
    guard_port_outcome(Ok(())).expect("installed");
    for kind in [
        io::ErrorKind::AlreadyExists,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::Other,
    ] {
        assert!(matches!(
            guard_port_outcome(Err(io::Error::from(kind))),
            Err(HardenError::SystemCall {
                step: "task_set_exception_ports(EXC_GUARD)",
                ..
            })
        ));
    }
}
