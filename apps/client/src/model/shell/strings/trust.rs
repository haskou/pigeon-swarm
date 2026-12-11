// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the trust in a contact: the card of a contact just added
//! ("Who is this, with the number"), the details of a contact, and the
//! comparison of the safety number.
//!
//! Taken from the approved design (`Contacts / who is this, with the number`,
//! `/ compare numbers`, `/ contact details`, `/ contact keys changed`, and
//! the refusal sheet "compare numbers"). The design drew one sample contact
//! and called her "her"; a real contact can be anyone, so these texts name
//! the contact or say "them" (marked "not in the design: no pronoun"). A text
//! marked "not in the design" waits for a copy review.

use super::{Framed, NamedNotice};
use crate::model::first_run::strings::Tone;
use crate::port::chat::{NumberFault, Trust};

/// The look of a trust chip: good, or to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipTone {
    /// The keys were compared.
    Ok,
    /// Not compared, or changed.
    Warn,
}

/// The line over the safety number.
pub const NUMBER_WITH: Framed = Framed::named("Your safety number with ", "");
/// The note under it. Not in the design: no pronoun.
pub const SAME_NUMBER: Framed = Framed::named(
    "",
    " sees the same number. Compare it together on a call you trust before you rely on this chat.",
);
/// "Back".
pub const BACK: &str = "Back";
/// "Type {name}’s number".
pub const TYPE_NUMBER: Framed = Framed::named("Type ", "’s number");
/// "Send a message".
pub const SEND_MESSAGE: &str = "Send a message";

/// The chip of a trust in a header or on a card: what the account library
/// stores, word for word.
#[must_use]
pub const fn chip(trust: Trust) -> (ChipTone, &'static str) {
    match trust {
        Trust::Verified => (ChipTone::Ok, "Verified"),
        Trust::NotVerified => (ChipTone::Warn, "Not verified"),
        Trust::KeysChangedVerified | Trust::KeysChangedNotVerified => {
            (ChipTone::Warn, "Keys changed")
        }
    }
}

/// The verdict chip of the details. The design dates a verified contact; the
/// account library keeps no date, so it says "Verified by you" (not in the
/// design).
#[must_use]
pub const fn verdict(trust: Trust) -> (ChipTone, &'static str) {
    match trust {
        Trust::Verified => (ChipTone::Ok, "Verified by you"),
        Trust::NotVerified => (ChipTone::Warn, "Not verified yet"),
        Trust::KeysChangedVerified | Trust::KeysChangedNotVerified => {
            (ChipTone::Warn, "Keys changed")
        }
    }
}

/// The note of a contact whose keys changed: sending is paused for a
/// verified one, a warning for one that was not verified. `None` for keys
/// that did not change. Not in the design: no pronoun.
#[must_use]
pub const fn keys_changed(trust: Trust) -> Option<NamedNotice> {
    let title = Framed::named("", "’s key may have been stolen or broken");
    match trust {
        Trust::KeysChangedVerified => Some(NamedNotice {
            tone: Tone::Danger,
            title,
            text: Framed::named(
                "Sending is paused. Talk to ",
                " outside Pigeon Swarm, for example on a call you trust, before you trust this chat. Then compare the number again.",
            ),
        }),
        Trust::KeysChangedNotVerified => Some(NamedNotice {
            tone: Tone::Warn,
            title,
            text: Framed::named(
                "You can still write, but do not trust this chat until you have talked to ",
                " outside Pigeon Swarm.",
            ),
        }),
        Trust::Verified | Trust::NotVerified => None,
    }
}

/// The hold bar of a paused conversation (`Chat / keys changed`): the
/// sentence of the design, without the step the details add. Not in the
/// design: no pronoun.
pub const HOLD_BAR: NamedNotice = NamedNotice {
    tone: Tone::Danger,
    title: Framed::named("", "’s key may have been stolen or broken"),
    text: Framed::named(
        "Sending is paused. Talk to ",
        " outside Pigeon Swarm, for example on a call you trust, before you trust this chat.",
    ),
};

/// The row of the details that compares the number: its title and the line
/// under it. The design dates a verified contact; no date is kept.
#[must_use]
pub const fn compare_row(trust: Trust) -> (Framed, Option<&'static str>) {
    match trust {
        Trust::NotVerified | Trust::KeysChangedNotVerified => {
            (Framed::named("Verify ", ""), Some("Compare a number, once"))
        }
        Trust::Verified => (Framed::plain("Safety number"), Some("You compared it")),
        Trust::KeysChangedVerified => (Framed::plain("Compare the number again"), None),
    }
}

/// "Keys and devices". The design shows the count of devices under it; the
/// row is a marker until the library lists the devices of a contact.
pub const KEYS_DEVICES: Framed = Framed::plain("Keys and devices");
/// "Confirm {name}": the row of a contact held by username that confirms it.
pub const HELD_CONFIRM_ROW: Framed = Framed::named("Confirm ", "");
/// The label of the profile of a contact held by username.
pub const HELD_PROFILE_LABEL: &str = "Profile";
/// "Rename {name}" and the line under it.
pub const RENAME: (Framed, &str) = (Framed::named("Rename ", ""), "Only you see the new name");
/// "Block {name}" and the line under it. Not in the design: no pronoun.
pub const BLOCK: (Framed, &str) = (Framed::named("Block ", ""), "Stops them writing to you");
/// "Delete {name}" and the line under it. Not in the design: no pronoun.
pub const DELETE: (Framed, &str) = (
    Framed::named("Delete ", ""),
    "Removes them from your contacts",
);

/// The title of the comparison.
pub const COMPARE_TITLE: Framed = Framed::named("Check that this is really ", "");
/// The sentence over it. Not in the design: no pronoun.
pub const COMPARE_INTRO: Framed = Framed::named(
    "",
    " sees a number on their screen. Ask them to read it to you or show it on a call you trust, not in this chat. Type it here. You only do this once.",
);
/// The label over the own number.
pub const YOUR_SCREEN: &str = "Your screen";
/// The label of the field. Not in the design, which names the contact: a
/// label holds no untrusted text.
pub const NUMBER_FIELD: &str = "Number on their screen";
/// The help of the field. Not in the design after the first sentence.
pub const NUMBER_HELP: &str = "Twelve groups of five digits. Type them as they show them.";
/// "Compare".
pub const COMPARE: &str = "Compare";
/// "Not now".
pub const NOT_NOW: &str = "Not now";
/// The line while the number is computed. Not in the design.
pub const NUMBER_LOADING: &str = "Computing the safety number…";
/// The line after a comparison the account library recorded as verified.
/// Not in the design.
pub const VERIFIED_DONE: Framed = Framed::named("You verified ", ".");

/// The words of a refused comparison, or of a number that could not be
/// computed: the sheet "compare numbers", and two texts not in the design.
#[must_use]
pub const fn number_fault(fault: NumberFault) -> NamedNotice {
    match fault {
        NumberFault::Mismatch => NamedNotice {
            tone: Tone::Danger,
            title: Framed::named("That is not the number for you and ", "."),
            text: Framed::named(
                "Check each group with ",
                " and type it again. If it still does not match, do not trust this chat.",
            ),
        },
        NumberFault::NotAContact => NamedNotice {
            tone: Tone::Warn,
            title: Framed::named("", " is not in your contacts."),
            // Not in the design: no pronoun.
            text: Framed::named("Add ", " first, then compare numbers."),
        },
        NumberFault::Retry => NamedNotice {
            tone: Tone::Warn,
            title: Framed::plain("This contact changed while you were checking."),
            text: Framed::plain("Open it again and try once more."),
        },
        NumberFault::NotChanged => NamedNotice {
            tone: Tone::Info,
            title: Framed::plain("There is nothing to confirm."),
            text: Framed::named("", "’s key has not changed since you last checked."),
        },
        NumberFault::Closed => NamedNotice {
            tone: Tone::Danger,
            title: Framed::plain("Your account is closed."),
            text: Framed::plain("Start Pigeon Swarm again."),
        },
        NumberFault::Unclassified => NamedNotice {
            tone: Tone::Warn,
            title: Framed::plain("The number could not be compared."),
            text: Framed::plain("Try again."),
        },
    }
}
