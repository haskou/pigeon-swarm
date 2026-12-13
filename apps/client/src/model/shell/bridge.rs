// SPDX-License-Identifier: AGPL-3.0-only
//! The notices and the not-built parts of the shell, with their words written
//! in the code.
//!
//! The first-run screens name their words by key ([`crate::text`]). The shell
//! does not yet: its notices and markers hold the English text itself, and
//! these two types keep it. They are drawn by `screens::shell::bridge`.
//! They go when the shell takes its words from the message files.

use crate::model::first_run::strings::Tone;

/// The words of a notice box of the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice {
    /// How loud it is.
    pub tone: Tone,
    /// Its title.
    pub title: &'static str,
    /// Its sentence.
    pub text: &'static str,
}

/// A part of a shell screen that is not built yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotBuilt {
    /// What the part is, for the name of the marker.
    pub what: &'static str,
}
