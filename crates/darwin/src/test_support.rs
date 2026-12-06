// SPDX-License-Identifier: AGPL-3.0-only
//! What the attach and guard tests of `pigeon-platform` need and cannot do themselves (they
//! forbid `unsafe`): attach to a process, and violate a Mach port guard. Compiled only with the
//! `test-support` feature, which `pigeon-platform` enables under `[dev-dependencies]` only
//! (`Rule::DarwinTestSupport` of `just guards`), and in this crate's own tests.

/// Tries to attach to the process `pid` with `ptrace(PT_ATTACHEXC)` and, when that succeeds,
/// detaches again. Against a process that denied attaching (`PT_DENY_ATTACH`) the kernel answers
/// `EBUSY` and posts `SIGSEGV` to the CALLING process (to any of its threads, so possibly after
/// this returns): run it in a child whose fatal-signal handlers are installed
/// ([`crate::process::exit_on_fatal_signals`]) and that waits a moment before it exits, so the
/// child exits with status 139 and no crash report is written.
///
/// # Errors
///
/// The attach was refused (`EPERM` for a process without the debugging entitlement), or `pid`
/// is not a process id.
#[cfg(target_os = "macos")]
pub fn try_attach(pid: u32) -> std::io::Result<()> {
    let pid = libc::pid_t::try_from(pid)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    crate::sys::ptrace::attach_and_detach(pid)
}

/// Constructs a Mach port guarded by a context and destroys it without the guard: a guard
/// violation (`EXC_GUARD`). Without a guard-exception port the kernel kills the process and
/// writes a crash report; with [`crate::process::exit_on_guard_exceptions`] the process ends
/// with [`crate::process::GUARD_EXIT_STATUS`]. Returns only when the violation did not end the
/// process at once (the exception is delivered asynchronously).
#[cfg(target_os = "macos")]
pub fn violate_a_port_guard() {
    crate::sys::mach::violate_a_port_guard();
}

#[cfg(all(test, target_os = "macos"))]
mod tests;
