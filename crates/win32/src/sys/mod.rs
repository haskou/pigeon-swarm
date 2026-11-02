// SPDX-License-Identifier: AGPL-3.0-only
//! The Windows half of the crate: every `unsafe` block lives under this module, and the
//! `allow(unsafe_code)` that lets it compile is on its `mod` line in `lib.rs`.
//!
//! The public functions of this module are re-exported by the portable modules
//! (`rename`, `owner`, `console`, `dump`, `memory`), which also own the types in their
//! signatures. A function here is safe to call and only translates between those typed
//! values and a system call: it builds NUL-terminated wide strings itself, checks every
//! status the system returns, frees every allocation the system hands over, and never lets
//! a pointer or a handle out.

pub(crate) mod console;
pub(crate) mod dump;
pub(crate) mod memory;
pub(crate) mod owner;
pub(crate) mod rename;

mod wide;
