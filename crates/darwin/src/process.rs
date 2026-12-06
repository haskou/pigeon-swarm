// SPDX-License-Identifier: AGPL-3.0-only
//! What a macOS process that holds secrets does to itself at start-up (ADR 0001 section 2.7.2
//! item 4, `harden_process` of `pigeon-platform`):
//! - [`deny_debugger_attach`]: `ptrace(PT_DENY_ATTACH)`, so a debugger of the same user that
//!   tries to attach is killed instead (the work of `PR_SET_DUMPABLE=0` on Linux, for `ptrace`);
//! - [`exit_on_fatal_signals`]: every signal whose default action writes a core image ends the
//!   process with `_exit(128 + signal)` instead, so the crash reporter writes no report with the
//!   register state of the thread;
//! - [`exit_on_guard_exceptions`]: a guard exception (`EXC_GUARD`, which the kernel turns into a
//!   kill with a crash report whatever the signal handlers say) is delivered to a port of this
//!   process, whose own thread ends the process with `_exit(`[`GUARD_EXIT_STATUS`]`)`.
//!
//! All three are process-wide and last for the life of the process; none can be undone. A
//! process that is already being traced when it denies attaching is ended by the kernel (status
//! `ENOTSUP`, 45): a binary run under `lldb` stops at the hardening. Not covered here: a task
//! port taken with `task_for_pid` (no `ptrace`); that route is closed by the hardened runtime
//! and System Integrity Protection, which module [`crate::signing`] reads.

/// The signals whose default action is "create core image" (`signal(3)` of macOS), with their
/// Darwin numbers: `SIGQUIT`, `SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGEMT`, `SIGFPE`, `SIGBUS`,
/// `SIGSEGV`, `SIGSYS`.
pub const FATAL_SIGNALS: [i32; 9] = [3, 4, 5, 6, 7, 8, 10, 11, 12];

/// The exit status after a guard exception: 128 + `SIGKILL`, the status the kernel itself gives
/// a process it kills for a guard violation, so a caller sees the same number either way.
pub const GUARD_EXIT_STATUS: i32 = 137;

/// No install was tried yet.
#[cfg(any(test, target_os = "macos"))]
const IDLE: u8 = 0;
/// An install is running.
#[cfg(any(test, target_os = "macos"))]
const INSTALLING: u8 = 1;
/// An install succeeded.
#[cfg(any(test, target_os = "macos"))]
const INSTALLED: u8 = 2;
/// An install failed; no other is tried in this process.
#[cfg(any(test, target_os = "macos"))]
const FAILED: u8 = 3;

/// A process-wide install that runs at most once and answers "installed" only after it
/// succeeded: the latch of [`exit_on_guard_exceptions`]. A failed install stays failed (a part of
/// it may be in place, so it is not retried), and a caller that finds the install still running
/// is refused, never told it is there.
#[cfg(any(test, target_os = "macos"))]
pub(crate) struct InstallOnce(std::sync::atomic::AtomicU8);

#[cfg(any(test, target_os = "macos"))]
impl InstallOnce {
    /// A latch on which no install was tried yet.
    pub(crate) const fn new() -> Self {
        Self(std::sync::atomic::AtomicU8::new(IDLE))
    }

    /// Runs `install` if no install was tried yet and answers its result; answers `Ok` without
    /// running it when an earlier install succeeded.
    ///
    /// # Errors
    ///
    /// The error of `install`; an error when an earlier install failed or one is still running.
    pub(crate) fn run(&self, install: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        match self.0.compare_exchange(IDLE, INSTALLING, SeqCst, SeqCst) {
            Ok(_) => {
                let installed = install();
                self.0
                    .store(if installed.is_ok() { INSTALLED } else { FAILED }, SeqCst);
                installed
            }
            Err(INSTALLED) => Ok(()),
            Err(INSTALLING) => Err(std::io::Error::other(
                "the guard-exception port is still being installed by another thread",
            )),
            Err(_) => Err(std::io::Error::other(
                "an earlier install of the guard-exception port failed",
            )),
        }
    }
}

/// The exit status after the fatal `signal`: 128 + its number, what a shell shows for a process
/// killed by it.
#[must_use]
pub const fn exit_status_for(signal: i32) -> i32 {
    128 + signal
}

/// `ptrace(PT_DENY_ATTACH)`: from now on a `ptrace` attach to this process kills the attacher
/// (`SIGSEGV`) instead of tracing it.
///
/// # Errors
///
/// The system refused the request.
#[cfg(target_os = "macos")]
pub fn deny_debugger_attach() -> std::io::Result<()> {
    crate::sys::ptrace::deny_attach()
}

/// Installs, for every signal of [`FATAL_SIGNALS`], a handler that ends the process with
/// `_exit(`[`exit_status_for`]`(signal))`: no core image, no crash report. The handler runs on
/// the alternate signal stack where a thread has one (`SA_ONSTACK`) and blocks every other
/// signal while it runs. Replaces the stack-overflow handler of the Rust runtime (its message
/// is lost; the process still ends).
///
/// # Errors
///
/// `sigaction` failed for one of the signals; the handlers installed before it stay.
#[cfg(target_os = "macos")]
pub fn exit_on_fatal_signals() -> std::io::Result<()> {
    crate::sys::signal::exit_on_fatal_signals()
}

/// Redirects the guard exceptions (`EXC_MASK_GUARD` only) of this task to a new port and starts
/// a thread that waits on it and ends the process with `_exit(`[`GUARD_EXIT_STATUS`]`)` on any
/// message: the kernel writes no crash report for an exception the task handles. The message
/// is never parsed and carries no thread state. Only the guard exceptions are taken: a crash or
/// corpse notification stays with the system (redirecting those moves the report to a folder
/// that every administrator can read).
///
/// `Ok` once the port is installed: by this call, or by an earlier call of this process (which
/// then installs nothing more). Only an install that completed counts.
///
/// # Errors
///
/// A Mach call failed, or the thread could not be started; and on every later call in the same
/// process after such a failure, or while another thread is still installing.
#[cfg(target_os = "macos")]
pub fn exit_on_guard_exceptions() -> std::io::Result<()> {
    crate::sys::mach::exit_on_guard_exceptions()
}

#[cfg(test)]
mod tests;
