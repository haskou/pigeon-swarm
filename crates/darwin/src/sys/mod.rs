// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS half of the crate: every `unsafe` block lives under this module, and each family of
//! system calls has its own `allow(unsafe_code)` on its `mod` line below, with its reason. This
//! file itself holds no `unsafe` code, and neither may a new file without its own reviewed line.
//!
//! The functions here are re-exported by the portable modules (`acl`, `process`, `signing`,
//! `test_support`), which own the types in their signatures. A function here is safe to call
//! and only translates between those typed values and a system call: it takes a descriptor as a
//! `BorrowedFd`, checks every status the system returns, reads `errno` right after the failing
//! call on the same thread, frees every allocation the system hands over, and never lets a
//! pointer out.

#[allow(
    unsafe_code,
    reason = "the access control list calls of libSystem, which libc does not declare (ADR 0004 section 15)"
)]
pub(crate) mod acl;
#[allow(
    unsafe_code,
    reason = "csops and csr_get_active_config, the code-signing and integrity reads (ADR 0004 section 15)"
)]
pub(crate) mod csops;
#[allow(
    unsafe_code,
    reason = "the guard-exception port of the task, Mach calls libc does not declare (ADR 0004 section 15)"
)]
pub(crate) mod mach;
#[allow(
    unsafe_code,
    reason = "ptrace(PT_DENY_ATTACH) and the attach of the tests (ADR 0004 section 15)"
)]
pub(crate) mod ptrace;
#[allow(
    unsafe_code,
    reason = "sigaction of the fatal signals and the _exit of their handler (ADR 0004 section 15)"
)]
pub(crate) mod signal;
