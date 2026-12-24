// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the Security and recovery page that depend on a state: how this
//! device is protected, and what a check of the paper copy came to.
//!
//! A level that is not known is said, never guessed. An answer that compared
//! nothing says so, and none says that the paper is right or wrong: only the
//! typed text is known.

use crate::model::first_run::strings::{Notice, SYSTEM_LOGIN_NOTICE, Tone, ready};
use crate::model::shell::NotRight;
use crate::port::first_run::Tier;
use crate::text::arguments::Groups;
use crate::text::first_run::protect;
use crate::text::security::{answer, page};
use crate::text::shell::notice;
use crate::text::{Key, NoArgs};

/// What the card about the protection of this device says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    /// The name of the level.
    pub label: Key<NoArgs>,
    /// The notice of the level, over its text.
    pub notice: Option<Notice>,
    /// What the level means.
    pub text: Key<NoArgs>,
}

/// The words of the level `tier`; `None` is a level nobody named.
#[must_use]
pub const fn protection(tier: Option<Tier>) -> Protection {
    let (label, notice, text) = match tier {
        Some(Tier::Hardware) => (protect::LEVEL_HARDWARE, None, page::HARDWARE_TEXT),
        Some(Tier::SystemLogin) => (
            ready::tier(Tier::SystemLogin),
            Some(SYSTEM_LOGIN_NOTICE),
            page::SYSTEM_LOGIN_TEXT,
        ),
        // Its notice is the banner of the window.
        Some(Tier::PasswordOnly) => (
            ready::tier(Tier::PasswordOnly),
            None,
            page::PASSWORD_ONLY_TEXT,
        ),
        Some(Tier::Unrecognised) | None => {
            (ready::tier(Tier::Unrecognised), None, page::UNKNOWN_TEXT)
        }
    };
    Protection {
        label,
        notice,
        text,
    }
}

/// What the form says of a check that was no match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// A title and a sentence.
    Notice(Notice),
    /// One sentence.
    Line(Tone, Key<NoArgs>),
    /// One sentence with these numbers of groups in it.
    Groups(Tone, Key<Groups>, Vec<u8>),
}

/// The words of `not_right`.
#[must_use]
pub fn not_right(not_right: &NotRight) -> Said {
    match not_right {
        NotRight::OtherSeed => {
            Said::Notice(Notice::danger(answer::OTHER_TITLE, answer::OTHER_TEXT))
        }
        NotRight::Groups(groups) => Said::Groups(
            Tone::Danger,
            if groups.len() == 1 {
                answer::GROUP
            } else {
                answer::GROUPS_OF_MANY
            },
            groups.clone(),
        ),
        NotRight::NoSeed => Said::Line(Tone::Danger, answer::NO_SEED),
        NotRight::NotChecked => {
            Said::Notice(Notice::warn(answer::NOT_RUN_TITLE, answer::NOT_RUN_TEXT))
        }
        NotRight::Closed => Said::Notice(Notice::danger(
            notice::CLOSED_TITLE,
            notice::START_AGAIN_TEXT,
        )),
    }
}
