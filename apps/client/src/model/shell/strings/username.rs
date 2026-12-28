// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the own username that depend on a state of the model: its chip,
//! what the page says while the node has not confirmed it, and why the username
//! was not read. The words of a fault are in [`crate::model::username_words`].
//!
//! The chip says who may still find the person, by what a node may hold, and
//! never that a name is found while a change or a renewal waits for the node.

use super::{CLOSED, start_fault};
use crate::model::first_run::strings::{Notice, Tone};
use crate::model::shell::account::OwnUsername;
use crate::model::shell::username::Stopped;
use crate::model::username_words::{HALFWAY, find_text, node_fault};
use crate::port::chat::{Findable, StartFault};
use crate::port::username::{OwnName, Standing, UsernameFault};
use crate::text::first_run::names;
use crate::text::look::{ChipTone, Line, PersonNotice};
use crate::text::shell::account;
use crate::text::username::{page, refused, waits};
use crate::text::{Key, NoArgs};

/// The chip of the own username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameChip {
    /// How loud it is.
    pub tone: ChipTone,
    /// Its words.
    pub words: Key<NoArgs>,
    /// It waits for the node: it has the clock.
    pub waiting: bool,
}

impl NameChip {
    /// A chip that waits for nothing.
    const fn of(tone: ChipTone, words: Key<NoArgs>) -> Self {
        Self {
            tone,
            words,
            waiting: false,
        }
    }
}

/// The chip of the username that is held, or of none.
#[must_use]
pub const fn held_chip(held: Option<&OwnName>) -> NameChip {
    let Some(held) = held else {
        return NameChip::of(ChipTone::Quiet, account::HANDLE_NONE);
    };
    match held.standing {
        Standing::Waiting | Standing::Renewing => NameChip {
            tone: ChipTone::Quiet,
            words: page::CHIP_WAITING,
            waiting: true,
        },
        Standing::Confirmed | Standing::RenewalRefused => match held.findable {
            Findable::ByName => NameChip::of(ChipTone::Good, account::HANDLE_BY_NAME),
            Findable::FullUsernameOnly => NameChip::of(ChipTone::Quiet, account::HANDLE_FULL_ONLY),
            Findable::NotPublished => NameChip::of(ChipTone::Quiet, account::HANDLE_WITHDRAWN),
        },
    }
}

/// The chip of the own username. A username that is not known yet has none.
#[must_use]
pub const fn username_chip(username: &OwnUsername) -> Option<NameChip> {
    match username {
        OwnUsername::Unknown => None,
        OwnUsername::NotPublished => Some(held_chip(None)),
        OwnUsername::Named(held) => Some(held_chip(Some(held))),
    }
}

/// What the page says while the node has not confirmed what is held.
#[must_use]
pub const fn standing_note(standing: Standing) -> Option<Notice> {
    match standing {
        Standing::Confirmed => None,
        Standing::Waiting => Some(Notice::info(waits::WAITING_TITLE, waits::WAITING_TEXT)),
        Standing::Renewing => Some(Notice::info(waits::RENEWING_TITLE, waits::RENEWING_TEXT)),
        Standing::RenewalRefused => Some(Notice::warn(
            waits::RENEW_REFUSED_TITLE,
            waits::RENEW_REFUSED_TEXT,
        )),
    }
}

/// The node did not take back a published name that it does not allow now. The
/// name in it is that one.
const NOT_TAKEN_BACK: PersonNotice = PersonNotice::new(
    Tone::Danger,
    Line::Plain(refused::WITHDRAW_KEPT_TITLE),
    Line::Named(refused::WITHDRAW_KEPT_TEXT),
);

/// The notice of a change the node did not take all of.
#[must_use]
pub const fn stopped(why: &Stopped) -> PersonNotice {
    match why {
        Stopped::Node(fault) | Stopped::Earlier(fault) => node_fault(*fault),
        Stopped::NotTakenBack => NOT_TAKEN_BACK,
        Stopped::Halfway { .. } => HALFWAY,
    }
}

/// Why the username was not read when the page opened. Nothing was changed, so
/// it never says that a change may be lost.
#[must_use]
pub const fn read_fault(fault: UsernameFault) -> Notice {
    match fault {
        UsernameFault::Closed => CLOSED,
        UsernameFault::DeviceRemoved => start_fault(StartFault::DeviceRemoved),
        UsernameFault::TooShort
        | UsernameFault::TooLong
        | UsernameFault::Email
        | UsernameFault::Character
        | UsernameFault::FirstLetter
        | UsernameFault::EndsWithSeparator
        | UsernameFault::TwoSeparators
        | UsernameFault::Phone
        | UsernameFault::Reserved
        | UsernameFault::TooSoon { .. }
        | UsernameFault::Node(_)
        | UsernameFault::RenameStopped(_)
        | UsernameFault::Unreachable
        | UsernameFault::NoUsername
        | UsernameFault::Store
        | UsernameFault::Busy
        | UsernameFault::Unclassified => Notice::warn(page::NOT_READ_TITLE, names::NOT_SAVED_TEXT),
    }
}

/// The sentence of the choice `findable`: the one of the first run, and one for
/// the choice that has none there.
#[must_use]
pub const fn choice_text(findable: Findable) -> Key<NoArgs> {
    match find_text(findable) {
        Some(text) => text,
        None => page::BY_NAME_TEXT,
    }
}
