// SPDX-License-Identifier: AGPL-3.0-only
//! The one crate that holds every macOS `unsafe` call (ADR 0004 section 15).
//!
//! Every other member keeps `unsafe_code = "forbid"`, which `rustc` enforces even against an
//! `allow` (E0453); here the lint is `deny`. The public surface is safe and typed: no `unsafe`
//! function and no raw pointer or Core Foundation reference crosses it. The only dependent is
//! `pigeon-platform`, under `cfg(target_os = "macos")` (`ALLOWED_EDGES` of
//! `tools/guards/metadata_check.py`), which holds every decision over the answers given here.
//!
//! Each module has a portable half, compiled and tested on every target, and a macOS half in
//! `sys` that only translates between those values and the system call. The Security functions
//! are declared by this crate alone (`sys::security`), so a function that is not declared there
//! cannot be called; the value of an item never passes through a `CFData`.
//!
//! Rules: one operation and a `// SAFETY:` comment per `unsafe` block
//! (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`). Two calls handle a secret. The
//! read of a stored value wipes the framework's buffer before it is freed and hands out a zeroizing
//! buffer with no `Debug` or `Display`. The security chip (`chip`, over the Swift part in `swift/`)
//! writes its two results into memory that the caller owns and nowhere else.

pub mod acl;
pub mod boot_session;
pub mod chip;
pub mod keychain;
pub mod language;
pub mod signature;
pub mod user;

#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "the one crate that calls the macOS system (ADR 0004 section 15)"
)]
mod sys;
