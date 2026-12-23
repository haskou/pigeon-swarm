// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the own username that depend on a state of the model: its chip,
//! what the page says while the node has not confirmed it, and one text for
//! each fault.
//!
//! The chip says who may still find the person, by what a node may hold, and
//! never that a name is found while a change or a renewal waits for the node.

use super::nodes::Chip as Tone;
use super::{CLOSED, Line, PersonNotice, TRANSPORT, start_fault};
use crate::model::first_run::strings::{Notice, Tone as Weight};
use crate::model::shell::account::OwnUsername;
use crate::model::shell::username::Stopped;
use crate::port::chat::{Findable, StartFault};
use crate::port::username::{NodeFault, OwnName, Standing, UsernameFault};
use crate::text::arguments::Counted;
use crate::text::first_run::names;
use crate::text::shell::account;
use crate::text::username::{faults, page, refused, rules, waits};
use crate::text::{Key, NoArgs};

/// The chip of the own username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameChip {
    /// How loud it is.
    pub tone: Tone,
    /// Its words.
    pub words: Key<NoArgs>,
    /// It waits for the node: it has the clock.
    pub waiting: bool,
}

impl NameChip {
    /// A chip that waits for nothing.
    const fn of(tone: Tone, words: Key<NoArgs>) -> Self {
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
        return NameChip::of(Tone::Quiet, account::HANDLE_NONE);
    };
    match held.standing {
        Standing::Waiting | Standing::Renewing => NameChip {
            tone: Tone::Quiet,
            words: page::CHIP_WAITING,
            waiting: true,
        },
        Standing::Confirmed | Standing::RenewalRefused => match held.findable {
            Findable::ByName => NameChip::of(Tone::Good, account::HANDLE_BY_NAME),
            Findable::FullUsernameOnly => NameChip::of(Tone::Quiet, account::HANDLE_FULL_ONLY),
            Findable::NotPublished => NameChip::of(Tone::Quiet, account::HANDLE_WITHDRAWN),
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

/// Where the text of a fault stands, and its words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    /// Under the field of the name, which is in its error state.
    Help(Key<NoArgs>),
    /// A notice over the form.
    Note(Notice),
    /// The notice of a change that comes too soon, with the hours to wait.
    TooSoon(Counted),
    /// A notice in the dialog of a change the node did not take.
    Dialog(PersonNotice),
}

/// Why a username was not read or not changed.
#[must_use]
pub const fn fault(fault: UsernameFault) -> Placed {
    match fault {
        UsernameFault::TooShort => Placed::Help(rules::TOO_SHORT_HELP),
        UsernameFault::TooLong => Placed::Help(rules::TOO_LONG_HELP),
        UsernameFault::Email => Placed::Help(rules::EMAIL_HELP),
        UsernameFault::Character => Placed::Help(rules::CHARACTER_HELP),
        UsernameFault::FirstLetter => Placed::Help(rules::FIRST_LETTER_HELP),
        UsernameFault::EndsWithSeparator => Placed::Help(rules::ENDS_HELP),
        UsernameFault::TwoSeparators => Placed::Help(rules::SEPARATORS_HELP),
        UsernameFault::Phone => Placed::Help(rules::PHONE_HELP),
        UsernameFault::Reserved => Placed::Help(rules::RESERVED_HELP),
        UsernameFault::TooSoon { hours } => Placed::TooSoon(Counted { count: hours }),
        UsernameFault::Node(fault) => Placed::Dialog(node_fault(fault)),
        UsernameFault::RenameStopped(_) => Placed::Dialog(HALFWAY),
        UsernameFault::Unreachable => Placed::Note(TRANSPORT),
        UsernameFault::NoUsername => {
            Placed::Note(Notice::warn(faults::NONE_TITLE, faults::NONE_TEXT))
        }
        UsernameFault::DeviceRemoved => Placed::Note(start_fault(StartFault::DeviceRemoved)),
        UsernameFault::Store => {
            Placed::Note(Notice::danger(faults::STORE_TITLE, faults::STORE_TEXT))
        }
        UsernameFault::Closed => Placed::Note(CLOSED),
        UsernameFault::Unclassified => Placed::Note(Notice::warn(
            faults::UNCLASSIFIED_TITLE,
            faults::UNCLASSIFIED_TEXT,
        )),
    }
}

/// The old name is withdrawn and the node did not take all of the new one. The
/// name in it is the old one.
const HALFWAY: PersonNotice = PersonNotice::new(
    Weight::Danger,
    Line::Plain(refused::RENAME_STOPPED_TITLE),
    Line::Named(refused::RENAME_STOPPED_TEXT),
);

/// The node did not take back a published name that it does not allow now. The
/// name in it is that one.
const NOT_TAKEN_BACK: PersonNotice = PersonNotice::new(
    Weight::Danger,
    Line::Plain(refused::WITHDRAW_KEPT_TITLE),
    Line::Named(refused::WITHDRAW_KEPT_TEXT),
);

/// What the node answered to a change it did not take. The name in it is the
/// name it answered about.
const fn node_fault(fault: NodeFault) -> PersonNotice {
    match fault {
        NodeFault::KeyFull => PersonNotice::new(
            Weight::Danger,
            Line::Plain(refused::KEY_FULL_TITLE),
            Line::Named(refused::KEY_FULL_TEXT),
        ),
        NodeFault::AccountCap => PersonNotice::plain(Notice::danger(
            refused::ACCOUNT_CAP_TITLE,
            refused::ACCOUNT_CAP_TEXT,
        )),
        NodeFault::NetworkFull => PersonNotice::plain(Notice::warn(
            refused::NETWORK_FULL_TITLE,
            refused::NETWORK_FULL_TEXT,
        )),
        NodeFault::NodeLimit => PersonNotice::plain(Notice::danger(
            refused::NODE_LIMIT_TITLE,
            refused::NODE_LIMIT_TEXT,
        )),
        NodeFault::TimeRefused => PersonNotice::plain(Notice::danger(
            refused::NOT_ACCEPTED_TITLE,
            refused::TIME_REFUSED_TEXT,
        )),
        NodeFault::NotAdmitted => PersonNotice::plain(Notice::danger(
            refused::NOT_ADMITTED_TITLE,
            refused::NOT_ADMITTED_TEXT,
        )),
        NodeFault::NameKept => PersonNotice::new(
            Weight::Danger,
            Line::Plain(refused::NAME_KEPT_TITLE),
            Line::Named(refused::NAME_KEPT_TEXT),
        ),
        NodeFault::NotAccepted => PersonNotice::plain(Notice::danger(
            refused::NOT_ACCEPTED_TITLE,
            refused::NOT_ACCEPTED_TEXT,
        )),
        NodeFault::NewerHeld => PersonNotice::plain(Notice::warn(
            refused::NEWER_HELD_TITLE,
            refused::NEWER_HELD_TEXT,
        )),
    }
}

/// The notice of a change the node did not take all of.
#[must_use]
pub const fn stopped(why: &Stopped) -> PersonNotice {
    match why {
        Stopped::Node(fault) => node_fault(*fault),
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
        | UsernameFault::Unclassified => Notice::warn(page::NOT_READ_TITLE, names::NOT_SAVED_TEXT),
    }
}

/// The title of the choice `findable`, in the words of the first run.
#[must_use]
pub const fn choice_title(findable: Findable) -> Key<NoArgs> {
    match findable {
        Findable::NotPublished => names::RADIO_NOT_PUBLISHED_TITLE,
        Findable::FullUsernameOnly => names::RADIO_FULL_USERNAME_TITLE,
        Findable::ByName => names::RADIO_BY_NAME_TITLE,
    }
}

/// The sentence of the choice `findable`.
#[must_use]
pub const fn choice_text(findable: Findable) -> Key<NoArgs> {
    match findable {
        Findable::NotPublished => names::RADIO_NOT_PUBLISHED_TEXT,
        Findable::FullUsernameOnly => names::RADIO_FULL_USERNAME_TEXT,
        Findable::ByName => page::BY_NAME_TEXT,
    }
}
