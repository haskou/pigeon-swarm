// SPDX-License-Identifier: AGPL-3.0-only
//! The home folder of the effective user, read from the password entry of the effective uid
//! (`getpwuid_r`), never from `$HOME`, which any parent process sets (ADR 0008 section 2.7; spec
//! section 3.15.5, The keychain). On macOS the function is `home_of_effective_user`.

/// Why the home folder of a uid could not be read. Carries no part of the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordEntryError {
    /// The system has no password entry for the uid.
    NoEntry,
    /// The entry has no home folder (an empty or missing `pw_dir`).
    NoHome,
    /// The entry is larger than the most this crate reads (64 KiB).
    TooLarge,
    /// `getpwuid_r` failed with this `errno` value.
    Os(i32),
}

#[cfg(target_os = "macos")]
pub use crate::sys::user::home_of_effective_user;
