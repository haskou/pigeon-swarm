// SPDX-License-Identifier: AGPL-3.0-only
//! The words of a username that the first run and the page of the own username
//! share: who can find the person, one text for each fault, and what a node
//! answered to a change it did not take.
//!
//! The module belongs to neither of them: it imports nothing of
//! `model::first_run` and nothing of `model::shell`.

use crate::port::chat::Findable;
use crate::port::username::{NodeFault, UsernameFault};
use crate::text::arguments::Counted;
use crate::text::first_run as keys;
use crate::text::look::{Line, Notice, PersonNotice, Tone};
use crate::text::shell::notice;
use crate::text::username::{faults, refused, rules};
use crate::text::{Key, NoArgs};

/// The account is closed, as the notices of the shell say it with a full stop.
/// Not in the design.
pub const CLOSED: Notice = Notice::danger(notice::CLOSED_DOT_TITLE, notice::START_AGAIN_TEXT);

/// The node did not answer (find sheet, Transport).
pub const TRANSPORT: Notice = Notice::warn(notice::TRANSPORT_TITLE, notice::TRANSPORT_TEXT);

/// The account removed this device.
pub const DEVICE_REMOVED: Notice = Notice::danger(
    notice::OPEN_DEVICE_REMOVED_TITLE,
    notice::OPEN_DEVICE_REMOVED_TEXT,
);

/// The title of the radio of `findable`, on the names screen of the first run and
/// on the page of the own username.
#[must_use]
pub const fn find_title(findable: Findable) -> Key<NoArgs> {
    match findable {
        Findable::NotPublished => keys::names::RADIO_NOT_PUBLISHED_TITLE,
        // Not in the design, which adds ", link or QR code": neither is
        // built.
        Findable::FullUsernameOnly => keys::names::RADIO_FULL_USERNAME_TITLE,
        Findable::ByName => keys::names::RADIO_BY_NAME_TITLE,
    }
}

/// The sentence of the radio of `findable`. The design gives the third
/// radio a sentence that repeats the typed username; this client hears
/// no typing, so that radio has none.
#[must_use]
pub const fn find_text(findable: Findable) -> Option<Key<NoArgs>> {
    match findable {
        // Not in the design, which says "with a link or QR code": the
        // contact card is the way that is built.
        Findable::NotPublished => Some(keys::names::RADIO_NOT_PUBLISHED_TEXT),
        Findable::FullUsernameOnly => Some(keys::names::RADIO_FULL_USERNAME_TEXT),
        Findable::ByName => None,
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
        UsernameFault::DeviceRemoved => Placed::Note(DEVICE_REMOVED),
        UsernameFault::Store => {
            Placed::Note(Notice::danger(faults::STORE_TITLE, faults::STORE_TEXT))
        }
        UsernameFault::Busy => Placed::Note(Notice::warn(faults::BUSY_TITLE, faults::BUSY_TEXT)),
        UsernameFault::Closed => Placed::Note(CLOSED),
        UsernameFault::Unclassified => Placed::Note(Notice::warn(
            faults::UNCLASSIFIED_TITLE,
            faults::UNCLASSIFIED_TEXT,
        )),
    }
}

/// The old name is withdrawn and the node did not take all of the new one. The
/// name in it is the old one.
pub const HALFWAY: PersonNotice = PersonNotice::new(
    Tone::Danger,
    Line::Plain(refused::RENAME_STOPPED_TITLE),
    Line::Named(refused::RENAME_STOPPED_TEXT),
);

/// What the node answered to a change it did not take. The name in it is the
/// name it answered about.
#[must_use]
pub const fn node_fault(fault: NodeFault) -> PersonNotice {
    match fault {
        NodeFault::KeyFull => PersonNotice::new(
            Tone::Danger,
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
            Tone::Danger,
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
