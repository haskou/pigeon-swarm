// SPDX-License-Identifier: AGPL-3.0-only
//! The languages the user prefers on this Mac, most preferred first
//! (`CFLocaleCopyPreferredLanguages`). The leaf returns the names as the system writes them
//! (`es-ES`, `zh-Hans-CN`); the caller maps them to a language it ships. On macOS the function is
//! `preferred_languages`.

/// The names read at most: the first ones, which are the most preferred.
pub const MAX_NAMES: usize = 8;

/// The longest name handed out, in bytes of UTF-8. Real names are far shorter; a longer one is
/// left out, never cut to fit.
pub const MAX_NAME_BYTES: usize = 64;

#[cfg(target_os = "macos")]
pub use crate::sys::language::preferred_languages;
