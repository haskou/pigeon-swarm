// SPDX-License-Identifier: AGPL-3.0-only
//! The languages the user prefers for the windows of this system, for a client that picks its
//! first language. A client calls this port and never asks the system itself, because only this
//! crate and its leaves have platform `cfg`.
//!
//! `preferred_ui_languages` gives the names, most preferred first, as the system writes them
//! (`es-ES`): at most eight, each of at most 64 bytes. The names are for one choice at the start:
//! do not log or keep them.
//!
//! macOS keeps the list in the settings of the user and gives it to no process through the
//! environment. On every other target the list is empty: on Linux the environment names the
//! language and the client reads it there.

#[cfg(test)]
mod tests;

/// The names of the preferred languages, most preferred first: at most eight, each of at most 64
/// bytes; empty when the system gives none. Do not log or keep them.
#[cfg(target_os = "macos")]
pub use pigeon_macos::language::preferred_languages as preferred_ui_languages;

/// The names of the preferred languages: none, because this target has no list of them. Do not log
/// or keep the names that another target gives.
#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn preferred_ui_languages() -> Vec<String> {
    vec![]
}
