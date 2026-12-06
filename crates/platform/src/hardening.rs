// SPDX-License-Identifier: AGPL-3.0-only
//! Process hardening at start-up: no core dumps (ADR 0001 section 2.7.2 item 4).
//!
//! That item requires core dumps to be off for every process that holds
//! secrets. First, the target must be admitted ([`crate::target_gate`]): every
//! native target but Linux gets [`HardenError::TargetRefused`] before any system
//! call. What the hardening does on each platform once its target is admitted:
//!
//! | Platform | Behaviour |
//! |---|---|
//! | Linux, Android | Two steps. (1) `setrlimit(RLIMIT_CORE, 0, 0)`: soft **and hard** limit zero, so the process cannot raise it again and children inherit it. (2) `prctl(PR_SET_DUMPABLE, 0)`: the kernel refuses to produce a core dump for a non-dumpable process, whatever `RLIMIT_CORE` and `core_pattern` say. Result: [`Hardening::CoreDumpsDisabled`]. |
//! | macOS | Not admitted today. Six steps, through `pigeon_darwin` (module `darwin`). (1) The running binary must carry the hardened runtime without `get-task-allow` (`csops`), else [`HardenError::NotHardenedRuntime`]: only then does the kernel keep the task port of this process from a debugger of the same user. (2) System Integrity Protection must be in its full default state (`csr_get_active_config` = 0), else [`HardenError::DebuggingNotRestricted`]: with any relaxation an entitled debugger may take the task port of a hardened process too. Both are reads, so a refused build changes nothing. (3) `setrlimit(RLIMIT_CORE, 0, 0)` as on Linux (measured on macOS 27.2: soft and hard zero, a later raise is refused, a child inherits it). (4) `ptrace(PT_DENY_ATTACH)`: a `ptrace` attach kills the attacher (the work of `PR_SET_DUMPABLE=0` on Linux, for `ptrace`). (5) A handler for every signal whose default action creates a core image ends the process with `_exit(128 + signal)`: no crash report with the registers of the thread. (6) Guard exceptions go to a port of this process whose own thread ends it with `_exit(137)`: no crash report for them either. Result: [`Hardening::CoreDumpsDisabled`]. A binary run under a debugger ends at step 4 (status 45). |
//! | iOS, the BSDs | Not admitted; the same `setrlimit` body, with the same limit of what it covers. |
//! | Windows | **No-op**, [`Hardening::Unsupported`]. Windows has no `RLIMIT_CORE`; crash dumps come from Windows Error Reporting, controlled by machine or user registry policy (`LocalDumps`), not by the process. Closing that needs a Win32 call (`SetErrorMode`, `unsafe`) through a safe wrapper crate. |
//! | `wasm32` (web client) | **No-op**, [`Hardening::Unsupported`]. The browser sandbox owns the address space; there is no core dump of the page's memory that the code could control. |
//!
//! Why `RLIMIT_CORE = 0` is not enough on Linux, and its limits: ADR 0001 section 2.12.

use std::io;

use crate::target_gate::{self, ClearedTarget, TargetRefused};

/// What [`harden_process`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Hardening {
    /// Core dumps are off for this process (and, for the limit, its children).
    CoreDumpsDisabled,
    /// This platform has no process-level control; nothing was changed.
    /// The caller should log it once (without any secret) and continue.
    Unsupported,
}

/// Why [`harden_process`] refused; the process must exit.
#[derive(Debug, thiserror::Error)]
pub enum HardenError {
    /// This native target is not admitted ([`crate::target_gate`]): nothing
    /// was changed. Prints the one line of [`TargetRefused`] and nothing else.
    #[error(transparent)]
    TargetRefused(TargetRefused),
    /// macOS: the running binary is not signed with the hardened runtime, or
    /// carries `get-task-allow`, so the kernel would give its task port to a
    /// debugger of the same user. Nothing was changed.
    #[error(
        "this macOS build is not signed with the hardened runtime (codesign -s - -o runtime): another process of the same user could read its memory"
    )]
    NotHardenedRuntime,
    /// macOS: System Integrity Protection is not in its default state, so the
    /// hardened runtime does not keep debuggers out. Nothing was changed.
    #[error(
        "System Integrity Protection is not in its default state on this Mac, so the hardened runtime does not keep debuggers out"
    )]
    DebuggingNotRestricted,
    /// The operating system refused one of the hardening calls.
    #[error("cannot disable core dumps: {step}")]
    SystemCall {
        /// The call that failed.
        step: &'static str,
        /// What the operating system answered.
        source: io::Error,
    },
}

/// Disables core dumps for the current process. Call it first thing in
/// `main`, before any secret exists and before any thread is started.
///
/// It is idempotent. Lowering a limit and clearing `dumpable` never need
/// privileges, so a failure is unexpected and the caller should treat it as
/// fatal for a process that holds secrets.
///
/// # Errors
///
/// [`HardenError::TargetRefused`] on a native target the rule does not admit
/// ([`crate::target_gate`]), before any system call;
/// [`HardenError::NotHardenedRuntime`] and
/// [`HardenError::DebuggingNotRestricted`] on macOS (see the table above),
/// before any change; [`HardenError::SystemCall`] when `setrlimit`,
/// `prctl(PR_SET_DUMPABLE)` or one of the macOS calls fails.
pub fn harden_process() -> Result<Hardening, HardenError> {
    harden_after(target_gate::clear_this_build())
}

/// [`harden_process`] with the clearance of the target given: the refusal is
/// the first statement, before any system call.
fn harden_after(clearance: Result<ClearedTarget, TargetRefused>) -> Result<Hardening, HardenError> {
    let _cleared = clearance.map_err(HardenError::TargetRefused)?;
    disable_core_dumps()
}

#[cfg(unix)]
fn disable_core_dumps() -> Result<Hardening, HardenError> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    #[cfg(target_os = "macos")]
    darwin::refuse_unless_debuggers_are_kept_out()?;

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|errno| HardenError::SystemCall {
        step: "setrlimit(RLIMIT_CORE)",
        source: errno.into(),
    })?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|errno| HardenError::SystemCall {
            step: "prctl(PR_SET_DUMPABLE)",
            source: errno.into(),
        })?;

    #[cfg(target_os = "macos")]
    darwin::deny_attach_and_crash_reports()?;

    Ok(Hardening::CoreDumpsDisabled)
}

/// Step 6 of macOS on the answer of the install: only `Ok` passes, which
/// `pigeon_darwin` answers for a port installed by this call or by an earlier
/// completed one (a second `harden_process`); every error, whatever its kind, is
/// the error of its call, never a pass. Pure, so every outcome is tested on
/// every host.
#[cfg(any(test, target_os = "macos"))]
fn guard_port_outcome(installed: io::Result<()>) -> Result<(), HardenError> {
    installed.map_err(|source| HardenError::SystemCall {
        step: "task_set_exception_ports(EXC_GUARD)",
        source,
    })
}

/// Steps 1 and 2 of macOS on the two readings: a reading that failed is the
/// error of its call, a binary that is not hardened or a machine whose
/// integrity protection is relaxed is refused. Pure, so every outcome is tested
/// on every host.
#[cfg(any(test, target_os = "macos"))]
fn judge_debugger_protection(
    hardened: io::Result<bool>,
    restricts_debugging: io::Result<bool>,
) -> Result<(), HardenError> {
    let hardened = hardened.map_err(|source| HardenError::SystemCall {
        step: "csops(CS_OPS_STATUS)",
        source,
    })?;
    if !hardened {
        return Err(HardenError::NotHardenedRuntime);
    }
    let restricts_debugging = restricts_debugging.map_err(|source| HardenError::SystemCall {
        step: "csr_get_active_config",
        source,
    })?;
    if !restricts_debugging {
        return Err(HardenError::DebuggingNotRestricted);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod darwin;

#[cfg(not(unix))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same signature as the unix version"
)]
fn disable_core_dumps() -> Result<Hardening, HardenError> {
    Ok(Hardening::Unsupported)
}

#[cfg(any(test, feature = "test-support"))]
pub mod denying;

#[cfg(test)]
mod target_tests;

#[cfg(test)]
mod judge_tests;

#[cfg(test)]
mod macos_tests;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[cfg(not(target_os = "macos"))]
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    #[cfg(not(target_os = "macos"))]
    use std::sync::{Mutex, PoisonError};

    /// The tests change process-wide state (limits, `dumpable`); `cargo test`
    /// runs them as threads of one process, so they take turns.
    #[cfg(not(target_os = "macos"))]
    static SERIAL: Mutex<()> = Mutex::new(());

    /// The turn of one test. Every test of the `hardening` modules that calls
    /// the real hardening takes it (`target_tests` too): a core limit set to
    /// zero by one thread breaks the control of another.
    #[cfg(not(target_os = "macos"))]
    pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(not(target_os = "macos"))]
    fn core_limit() -> (Option<u64>, Option<u64>) {
        let limit = getrlimit(Resource::Core);
        (limit.current, limit.maximum)
    }

    /// On macOS the hardening needs a hardened binary, which a test binary is
    /// not: the same checks run there in a signed child (`macos_tests`).
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn harden_process_sets_the_core_limit_to_zero() {
        let _turn = serial();
        // Negative control: put the limit at 1 byte first (lowering from
        // "unlimited" needs no privileges), then read it back. This proves
        // that `getrlimit` reflects real changes, so the final `(0, 0)` below
        // cannot come from a reader that always answers zero. If the hard
        // limit is already zero the baseline cannot be raised and the final
        // assertion holds trivially for the environment; say so loudly.
        let (_, hard) = core_limit();
        if hard == Some(0) {
            eprintln!("note: hard RLIMIT_CORE is already 0 here; control skipped");
        } else {
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(1),
                    maximum: hard,
                },
            )
            .expect("lower the soft limit to 1");
            assert_eq!(core_limit().0, Some(1));
        }

        let outcome = harden_process().expect("harden_process");
        assert_eq!(outcome, Hardening::CoreDumpsDisabled);
        assert_eq!(core_limit(), (Some(0), Some(0)));

        // The hard limit is zero too, so the process cannot raise it again.
        assert!(
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(1),
                    maximum: Some(1),
                },
            )
            .is_err(),
            "the limit must not be raisable"
        );

        // Idempotent.
        assert_eq!(
            harden_process().expect("second call"),
            Hardening::CoreDumpsDisabled
        );
        assert_eq!(core_limit(), (Some(0), Some(0)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn harden_process_makes_the_process_not_dumpable() {
        use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

        let _turn = serial();
        // Control: make the process dumpable first and read it back, so the
        // `NotDumpable` below cannot come from a getter that always answers
        // the same or from a process that started non-dumpable. Going back to
        // dumpable needs no privilege (the kernel allows 0 and 1).
        set_dumpable_behavior(DumpableBehavior::Dumpable).expect("make dumpable");
        assert_eq!(
            dumpable_behavior().expect("PR_GET_DUMPABLE"),
            DumpableBehavior::Dumpable,
            "control: the getter sees a real change"
        );

        let outcome = harden_process().expect("harden_process");
        assert_eq!(outcome, Hardening::CoreDumpsDisabled);
        assert_eq!(
            dumpable_behavior().expect("PR_GET_DUMPABLE"),
            DumpableBehavior::NotDumpable
        );

        // Idempotent.
        assert_eq!(
            harden_process().expect("second call"),
            Hardening::CoreDumpsDisabled
        );
        assert_eq!(
            dumpable_behavior().expect("PR_GET_DUMPABLE"),
            DumpableBehavior::NotDumpable
        );

        // Documented limit: the process can still read its own `/proc/self`.
        let status = std::fs::read_to_string("/proc/self/status")
            .expect("a non-dumpable process still reads its own /proc/self");
        assert!(status.contains("Name:"));
        let own_fds = std::fs::read_dir("/proc/self/fd")
            .expect("and lists its own descriptors")
            .count();
        assert!(own_fds > 0);
    }

    #[test]
    fn a_failed_system_call_names_its_step_and_leaves_its_cause_to_the_source() {
        use std::error::Error as _;

        let error = HardenError::SystemCall {
            step: "setrlimit(RLIMIT_CORE)",
            source: io::Error::other("refused by the test"),
        };
        assert_eq!(
            error.to_string(),
            "cannot disable core dumps: setrlimit(RLIMIT_CORE)"
        );
        assert_eq!(
            error.source().map(ToString::to_string),
            Some("refused by the test".to_owned())
        );
    }
}
