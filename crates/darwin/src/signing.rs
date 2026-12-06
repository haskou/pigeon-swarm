// SPDX-License-Identifier: AGPL-3.0-only
//! Whether another process of the same user can take the task port of this one.
//!
//! `ptrace(PT_DENY_ATTACH)` (module [`crate::process`]) governs `ptrace` only. A debugger of the
//! same user can also take the task port (`task_for_pid`) and read memory without `ptrace`; on
//! an ordinary build the system lets it once the user has authenticated the debugging right or
//! turned on Developer Mode. The kernel refuses that only when this binary carries the hardened
//! runtime (`CS_RUNTIME`) without the `get-task-allow` entitlement, and only while System
//! Integrity Protection keeps its debugging restriction. So a process that holds secrets reads
//! both and refuses to run unless both hold:
//! - [`of_this_process`] reads the code-signing flags of this process (`csops`,
//!   `CS_OPS_STATUS`); [`CodeSigning::is_hardened`] judges them;
//! - [`integrity_of_this_machine`] reads the active System Integrity Protection configuration
//!   (`csr_get_active_config`); [`Integrity::restricts_debugging`] judges it: only the full
//!   default (no relaxation bit at all) passes.
//!
//! The flag values are those of `kern/cs_blobs.h` of the macOS SDK's `Kernel.framework`; the
//! configuration bits those of XNU's `bsd/sys/csr.h` (both calls are exported by `libSystem` but
//! have no public user header).

/// `CS_VALID`: the code signature of the running binary is valid.
pub const CS_VALID: u32 = 0x0000_0001;
/// `CS_GET_TASK_ALLOW`: the binary carries `get-task-allow`, so its task port is given out.
pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
/// `CS_RUNTIME`: the binary is signed with the hardened runtime.
pub const CS_RUNTIME: u32 = 0x0001_0000;

/// The code-signing flags of one process, as the kernel reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeSigning {
    flags: u32,
}

impl CodeSigning {
    /// The flags as `csops(CS_OPS_STATUS)` reports them.
    #[must_use]
    pub const fn from_flags(flags: u32) -> Self {
        Self { flags }
    }

    /// The raw flag word.
    #[must_use]
    pub const fn flags(self) -> u32 {
        self.flags
    }

    /// Whether the kernel keeps the task port of this process from a debugger of the same user:
    /// a valid signature with the hardened runtime and without `get-task-allow`.
    #[must_use]
    pub const fn is_hardened(self) -> bool {
        self.flags & CS_VALID != 0
            && self.flags & CS_RUNTIME != 0
            && self.flags & CS_GET_TASK_ALLOW == 0
    }
}

/// The active System Integrity Protection configuration of the machine: a word of relaxation
/// bits, zero in the default state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Integrity {
    config: u32,
}

impl Integrity {
    /// The configuration as `csr_get_active_config` reports it.
    #[must_use]
    pub const fn from_config(config: u32) -> Self {
        Self { config }
    }

    /// The raw configuration word.
    #[must_use]
    pub const fn config(self) -> u32 {
        self.config
    }

    /// Whether the hardened runtime keeps debuggers out on this machine: only the full default
    /// configuration says so. Any relaxation bit refuses, among them `CSR_ALLOW_TASK_FOR_PID`
    /// (`1 << 2`), `CSR_ALLOW_KERNEL_DEBUGGER` (`1 << 3`) and `CSR_ALLOW_UNRESTRICTED_NVRAM`
    /// (`1 << 6`, which lets boot arguments turn the code-signing checks off).
    #[must_use]
    pub const fn restricts_debugging(self) -> bool {
        self.config == 0
    }
}

/// The code-signing flags of this process.
///
/// # Errors
///
/// The kernel refused the request.
#[cfg(target_os = "macos")]
pub fn of_this_process() -> std::io::Result<CodeSigning> {
    crate::sys::csops::status_of_this_process().map(CodeSigning::from_flags)
}

/// The active System Integrity Protection configuration of this machine.
///
/// # Errors
///
/// The system refused the request.
#[cfg(target_os = "macos")]
pub fn integrity_of_this_machine() -> std::io::Result<Integrity> {
    crate::sys::csops::active_integrity_config().map(Integrity::from_config)
}

#[cfg(test)]
mod tests;
