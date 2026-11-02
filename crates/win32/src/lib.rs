// SPDX-License-Identifier: AGPL-3.0-only
//! The one crate that holds every Win32 `unsafe` call (ADR 0004 section 11, spec §2.2).
//!
//! Every other member of the workspace keeps `unsafe_code = "forbid"`, which `rustc`
//! enforces even against an `allow` (error E0453). This crate is the single place where
//! the lint is `deny` instead, and the single place where a call into the operating system
//! needs a raw pointer or a handle. It offers safe, typed functions only: no function of
//! the public surface is `unsafe`, none takes or returns a raw pointer or a `HANDLE`, and
//! the caller never reads a `GetLastError` value by hand. Its only dependent is
//! `pigeon-platform` (the edge is in `ALLOWED_EDGES` of `tools/guards`), which wraps these
//! functions in its own ports; the callers of those ports are the cards that need them.
//!
//! # What the crate holds
//!
//! | Module | Windows function | Why it needs `unsafe` |
//! |---|---|---|
//! | [`rename`] | `durable_rename`: `FlushFileBuffers` on the source, `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`, then `FlushFileBuffers` on the moved file | wide-string pointers |
//! | [`owner`] | create, restrict and read the owner-only access-control list of a file or directory | security descriptors, `SECURITY_ATTRIBUTES`, SIDs behind raw pointers |
//! | [`console`] | `ConsoleInput`: unbuffered, echo-free `ReadConsoleW` into a caller-owned, wiped buffer | console handle, `SetConsoleMode` |
//! | [`dump`] | `disable_crash_dumps`: error mode, unhandled-exception filter, `WerSetFlags` | a callback and process-wide switches |
//! | [`memory`] | `read_memory_status`: `GlobalMemoryStatusEx` | an out-structure |
//!
//! Each module has a portable half, compiled on every target and tested on Linux in CI
//! (the flag sets, the verdict over an access-control list, the buffer bookkeeping), and a
//! Windows half under `cfg(windows)` that only translates between those typed values and
//! the system call. The Windows half is type-checked and linted for
//! `x86_64-pc-windows-msvc` in the toolchain image and its tests are built for a Windows
//! target; running them on a real machine is the job of the real-runner cards.
//!
//! # Rules of this crate
//!
//! - One responsibility per `unsafe` block: one operation, and a `// SAFETY:` comment
//!   (`clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` are
//!   `deny` in `Cargo.toml`).
//! - The only call that handles a secret is `console::ConsoleInput::read`. It reads into
//!   a buffer the caller owns and wipes that whole buffer when the read fails. No type of
//!   this crate that can sit next to a secret implements `Debug` or `Display`
//!   (`console::tests::the_console_input_prints_nothing`).
//! - A value read from the system that the caller will compare or trust (a SID, an
//!   access-control entry, a memory figure) is validated into a typed value first
//!   ([`owner::Sid::from_bytes`], [`memory::MemoryStatus::new`]).
//! - Nothing here is a cryptographic primitive.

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
