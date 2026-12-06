// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS steps of `disable_core_dumps` (the table of the module documentation), through
//! `pigeon_darwin`: steps 1 and 2 read and refuse before any change, steps 4 to 6 come after the
//! core limit.

use super::{HardenError, guard_port_outcome, judge_debugger_protection};

/// Steps 1 and 2: the hardened runtime of this binary and the default integrity protection of
/// this machine, both read before anything is changed.
pub(super) fn refuse_unless_debuggers_are_kept_out() -> Result<(), HardenError> {
    judge_debugger_protection(
        pigeon_darwin::signing::of_this_process()
            .map(pigeon_darwin::signing::CodeSigning::is_hardened),
        pigeon_darwin::signing::integrity_of_this_machine()
            .map(pigeon_darwin::signing::Integrity::restricts_debugging),
    )
}

/// Steps 4 to 6: no `ptrace` attach, no crash report for a fatal signal, none for a guard
/// exception. A guard port this process installed already is the state the step wants, so a
/// second hardening of the same process passes (`harden_process` is idempotent).
pub(super) fn deny_attach_and_crash_reports() -> Result<(), HardenError> {
    pigeon_darwin::process::deny_debugger_attach().map_err(|source| HardenError::SystemCall {
        step: "ptrace(PT_DENY_ATTACH)",
        source,
    })?;
    pigeon_darwin::process::exit_on_fatal_signals().map_err(|source| HardenError::SystemCall {
        step: "sigaction(fatal signals)",
        source,
    })?;
    guard_port_outcome(pigeon_darwin::process::exit_on_guard_exceptions())
}
