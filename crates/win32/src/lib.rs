// SPDX-License-Identifier: AGPL-3.0-only
//! The one crate that holds every Win32 `unsafe` call (ADR 0004 section 11, spec §2.2).
//!
//! Every other member keeps `unsafe_code = "forbid"`, which `rustc` enforces even against an
//! `allow` (E0453); here the lint is `deny`. The public surface is safe and typed: no `unsafe`
//! function, no raw pointer or `HANDLE`, no `GetLastError` read by hand. The only dependent is
//! `pigeon-platform` (`ALLOWED_EDGES` of `tools/guards/metadata_check.py`).
//!
//! Each module has a portable half, compiled and tested on every target, and a Windows half under
//! `cfg(windows)` that only translates between those values and the system call.
//!
//! Rules: one operation and a `// SAFETY:` comment per `unsafe` block
//! (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`). The only call that handles a
//! secret is `console::ConsoleInput::read`: a caller-owned buffer, wiped whole when the read fails,
//! and no type here that can sit next to a secret has `Debug` or `Display`. A value the caller will
//! trust (a SID, an access-control entry, a memory figure) is validated into a typed value first.

pub mod console;
pub mod dump;
pub mod memory;
pub mod owner;
pub mod rename;

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "the one crate that calls Win32 (ADR 0004 section 11)"
)]
mod sys;
