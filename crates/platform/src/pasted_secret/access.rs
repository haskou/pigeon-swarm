// SPDX-License-Identifier: AGPL-3.0-only
//! What the system does with a read of the pasteboard that the person did not
//! start. On macOS the answer and its type are those of the leaf `pigeon-macos`;
//! Linux has a type with the same names. ADR 0004 section 2 item 1 has the rule
//! over them.

#[cfg(target_os = "macos")]
pub(super) use pigeon_macos::pasteboard::{
    AccessBehavior as PasteboardAccess, access_behavior as of_the_system,
};

/// The answer of the system, with the names of the macOS setting
/// `accessBehavior`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "Linux has no such setting: one answer only")
)]
pub(super) enum PasteboardAccess {
    /// The program never caused a question, and a read can be the first.
    Default,
    /// A read shows a question to the person.
    Ask,
    /// A read shows no question.
    AlwaysAllow,
    /// A read is refused.
    AlwaysDeny,
    /// An answer that the program does not know.
    Unknown,
    /// The system has no such setting, or no pasteboard.
    Missing,
}

/// The answer on Linux: no system question exists there, so a read is always
/// allowed.
#[cfg(target_os = "linux")]
pub(super) fn of_the_system() -> PasteboardAccess {
    PasteboardAccess::AlwaysAllow
}
