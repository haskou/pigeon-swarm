// SPDX-License-Identifier: AGPL-3.0-only
//! The line that starts the app with a new profile folder, for the page of the
//! new folder and for the guide about an exposed seed.
//!
//! The line is a constant of the messages with an example path. It never holds
//! a path of this computer, so no name of a folder can become part of a command.

use super::restore_folder as key;
use crate::text::{Key, NoArgs};

/// The line that starts the app with another profile folder on the system the
/// app runs on, as a value of the root context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartLine {
    /// The program by its name: every system but macOS.
    Program,
    /// `open`, which starts a second app beside the one that runs: macOS.
    Bundle,
}

impl StartLine {
    /// The line of the system `os`, a name of `std::env::consts::OS`.
    #[must_use]
    pub fn of_system(os: &str) -> Self {
        if os == "macos" {
            Self::Bundle
        } else {
            Self::Program
        }
    }

    /// The line itself.
    #[must_use]
    pub const fn line(self) -> Key<NoArgs> {
        match self {
            Self::Program => key::LINE_LINUX,
            Self::Bundle => key::LINE_MACOS,
        }
    }

    /// What a start without the line opens.
    #[must_use]
    pub const fn without_it(self) -> Key<NoArgs> {
        match self {
            Self::Program => key::DOUBLE_CLICK_LINUX,
            Self::Bundle => key::DOUBLE_CLICK_MACOS,
        }
    }
}
