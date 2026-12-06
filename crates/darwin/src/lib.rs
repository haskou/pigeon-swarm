// SPDX-License-Identifier: AGPL-3.0-only
//! The one crate that holds every macOS `unsafe` call (ADR 0004 section 15, spec §2.2).
//!
//! Every other member but `pigeon-win32` keeps `unsafe_code = "forbid"`, which `rustc` enforces
//! even against an `allow` (E0453); here the lint is `deny`. The public surface is safe and
//! typed: no `unsafe` function, no raw pointer, no `acl_t`, no raw descriptor number (a file
//! enters as a [`std::os::fd::BorrowedFd`]), no `errno` read by hand by a caller. The only
//! dependent is `pigeon-platform` (`ALLOWED_EDGES` of `tools/guards/metadata_check.py`).
//!
//! Each module has a portable half, compiled and tested on every target, and a macOS half under
//! `cfg(target_os = "macos")` that only translates between those values and the system call:
//! - [`acl`]: the extended access control list of an open file (read, clear), so an
//!   inherited "allow" entry cannot make a mode-0600 file readable by another user unseen;
//! - [`process`]: `ptrace(PT_DENY_ATTACH)`, the exit on a fatal signal and the exit on a guard
//!   exception, so no debugger of the same user attaches and no crash report holds the
//!   registers of a process that holds secrets;
//! - [`signing`]: the code-signing flags of this process and the System Integrity Protection
//!   configuration of the machine, so a build without the hardened runtime refuses to run.
//!
//! Rules: one operation and a `// SAFETY:` comment per `unsafe` block
//! (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`); one
//! `#[allow(unsafe_code)]` per family of system calls, on its own `mod` line in `sys/mod.rs`, so
//! an `unsafe` block in any other file does not compile. No call here handles a secret.

pub mod acl;
pub mod process;
pub mod signing;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(target_os = "macos")]
mod sys;
