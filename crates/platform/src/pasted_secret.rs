// SPDX-License-Identifier: AGPL-3.0-only
//! The one read of the system pasteboard: it asks if the pasteboard still
//! holds a secret that the caller took from a paste, such as the recovery
//! seed, and clears it when it does ([`clear_if_still_held`]). Behind the
//! feature `pasteboard` (ADR 0004 section 2 item 1): only the desktop client
//! enables it. The write of public values is the module `clipboard`.
//!
//! Nothing that was read leaves this module: no text, no "it matched" and no
//! error, so no caller can use it as a read of the pasteboard or say that the
//! pasteboard is clean.

use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod selections;
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tests;

/// Whether a program may tell its user that it tries to clear a pasted secret
/// on this system, and so whether it calls [`clear_if_still_held`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PastedClear {
    /// The program makes the call.
    Tried,
    /// The program makes no call: on macOS the read could show the user a
    /// question of the system, and elsewhere there is nothing to call.
    NotTried,
}

impl PastedClear {
    /// The value of the system the program runs on.
    pub const CURRENT: Self = if cfg!(target_os = "linux") {
        Self::Tried
    } else {
        Self::NotTried
    };
}

/// Clears the system pasteboard if it still holds `pasted`, on Linux also the
/// PRIMARY selection. White space does not count in the comparison, because a
/// one-line field changes the line breaks of a pasted text; letter case does.
///
/// Best effort, with no report. An unreadable pasteboard, another text and a
/// blank `pasted` change nothing. A copy that the user makes between the start
/// of the read and the clear is lost. Out of reach: a pasteboard history, a copy
/// already sent to another device, a Wayland session without `XWayland`, a macOS
/// that denies the program the read. A macOS that asks can show its question
/// because of this call, which then waits for the answer. On a target other than
/// Linux and macOS it does nothing.
///
/// The call blocks without a bound: on `X11` the owner of a selection can hold
/// its answer back or never end it. So it belongs on a thread of its own that
/// nothing waits for, one at a time. It never takes the lock of
/// `clipboard::write_public_text`.
///
/// The comparison is not constant-time: a program that could time it runs as
/// the same user and can read the pasteboard itself (threat model section 2.3).
pub fn clear_if_still_held(pasted: &Zeroizing<String>) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _ = selections::clear_on_the_system(pasted);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = pasted;
}
