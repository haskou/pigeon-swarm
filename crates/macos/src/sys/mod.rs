// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS half of the crate: every `unsafe` block lives under this module, and the
//! `allow(unsafe_code)` that lets it compile is on its `mod` line in `lib.rs`.
//!
//! The public functions of this module are re-exported by the portable modules (`keychain`,
//! `language`, `user`, `boot_session`, `signature`, `chip`), which also own the types in their
//! signatures. A function here is safe to call and only translates between those typed values and
//! a system call: it builds the C strings and the Core Foundation values itself, checks every
//! status the system returns, releases every reference the system hands over, and never lets a
//! pointer out.

pub(crate) mod acl;
pub(crate) mod boot_session;
#[cfg(target_arch = "aarch64")]
pub(crate) mod chip;
pub(crate) mod keychain;
pub(crate) mod language;
pub(crate) mod signature;
pub(crate) mod user;

mod access;
mod security;
