// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the add flow and of the own contact card.
//!
//! Taken from the approved design (`Contacts / add by username`, `/ add by
//! pasting a card`, `/ card refused`, `/ username not found`, and the
//! refusal sheets "add a contact" and "find a person"). A text marked "not in
//! the design" waits for a copy review. A name typed or found is untrusted:
//! the screen draws it isolated between the words of a [`Framed`].

use super::Framed;
use crate::model::first_run::strings::Tone;
use crate::model::shell::bridge::Notice;
use crate::port::chat::{AddFault, CardFault, FindFault, PasteFault};

/// The title of the add flow.
pub const TITLE: &str = "Add a contact";
/// The segment of the search by name.
pub const WAY_USERNAME: &str = "Username";
/// The segment of the pasted card.
pub const WAY_CARD: &str = "Contact card";
/// The name of the group of the two segments. Not in the design.
pub const WAYS: &str = "How to add";
/// The label of the search field. Not in the design, which says "Username or
/// invite link": invite links are not built.
pub const SEARCH_LABEL: &str = "Username";
/// The button of the search form. Not in the design.
pub const SEARCH: &str = "Search";
/// The line while the search runs. Not in the design.
pub const SEARCHING: &str = "Searching…";
/// The help of the search field when nobody published the name. Not in the
/// design, which ends "ask for their link": invite links are not built.
pub const NOT_FOUND: &str =
    "No one has this username. Check the spelling, or ask for their contact card.";
/// The word before the hex of an account.
pub const FINGERPRINT: &str = "Fingerprint";
/// The chip of every result and of every card read.
pub const NOT_VERIFIED: &str = "Not verified";
/// The words of "Add {username}". Not in the design.
pub const ADD_NAMED: Framed = Framed::named("Add ", "");
/// "Back".
pub const BACK: &str = "Back";
/// The title of the note under the results.
pub const NOT_UNIQUE_TITLE: &str = "Names are not unique.";
/// The sentence of that note, with the name searched. Not in the design after
/// the first sentence: the app shows no letters after the `#` yet.
pub const NOT_UNIQUE: Framed = Framed::named(
    "Anyone can call themselves ",
    ". Compare the fingerprint, and after you add, the safety number. A search by name may also miss people.",
);

/// The line over the results, with the count and the name searched: what is
/// before the name, and what is after it.
#[must_use]
pub fn result_line(count: usize) -> (String, &'static str) {
    let before = if count == 1 {
        "1 person named “".to_owned()
    } else {
        format!("{count} people named “")
    };
    (
        before,
        "” in the Public network. This search looks only in that network.",
    )
}

/// The first 16 digits of an account id in hex, in 4 groups, as the design
/// writes a fingerprint.
#[must_use]
pub fn fingerprint(hex: &str) -> String {
    let digits: Vec<char> = hex
        .chars()
        .take(16)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    digits
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Where the words of a refused search go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindPlaced {
    /// Under the field, as its help in the error state.
    Help(&'static str),
    /// In a note under the field.
    Note(Notice),
}

/// The words of a refused search. Not in the design, but the node that does
/// not answer (find sheet, Transport).
#[must_use]
pub const fn find_fault(fault: FindFault) -> FindPlaced {
    match fault {
        FindFault::Format => FindPlaced::Help(
            "This is not a username. Lowercase letters, numbers, dot and underscore.",
        ),
        FindFault::FullHandle => {
            FindPlaced::Help("Search by the name before the #. Full usernames come later.")
        }
        FindFault::NotComplete | FindFault::Unclassified => FindPlaced::Note(Notice {
            tone: Tone::Warn,
            title: "The search did not finish.",
            text: "Try again.",
        }),
        FindFault::Unreachable => FindPlaced::Note(TRANSPORT),
        FindFault::Refused => FindPlaced::Note(Notice {
            tone: Tone::Warn,
            title: "Your node did not answer the search.",
            text: "Try again later.",
        }),
        FindFault::Closed => FindPlaced::Note(CLOSED),
    }
}

/// The node did not answer (find sheet, Transport).
const TRANSPORT: Notice = Notice {
    tone: Tone::Warn,
    title: "Could not reach the node.",
    text: "Check your connection and try again.",
};

/// The account is closed. Not in the design.
const CLOSED: Notice = Notice {
    tone: Tone::Danger,
    title: "Your account is closed.",
    text: "Start Pigeon Swarm again.",
};

/// The label of the paste field.
pub const CARD_LABEL: &str = "Contact card";
/// Its help.
pub const CARD_HELP: &str = "Paste the card your friend sent you.";
/// The button of the paste form. Not in the design.
pub const READ_CARD: &str = "Read card";
/// The line under a refused card.
pub const PASTE_WHOLE: &str = "Paste the whole card, with nothing before or after it.";
/// The line over the account a card names.
pub const CARD_FOR: &str = "This card is for";
/// The button that adds the account of a card. Not in the design, which
/// names the person: a card carries no name.
pub const ADD_CARD: &str = "Add this contact";

/// The words of a pasted text that is not read as a card: the sheet "add a
/// contact", and two texts not in the design.
#[must_use]
pub const fn paste_fault(fault: PasteFault) -> Notice {
    let (title, text) = match fault {
        PasteFault::NotACard => (
            "This is not a contact card.",
            "Copy the whole card your friend sent you and paste it again.",
        ),
        PasteFault::TooLarge => (
            "That is too long to be a contact card.",
            "Copy only the card, with nothing before or after it, and try again.",
        ),
        PasteFault::Truncated => (
            "The card is cut short.",
            "Part of it is missing. Ask for the card again and copy all of it.",
        ),
        PasteFault::UnknownVersion => (
            "This card is from a version this app does not know.",
            "Ask your friend to update Pigeon Swarm and send a new card.",
        ),
        PasteFault::InvalidCount => (
            "The card does not say where to reach this person.",
            "Ask for a new card.",
        ),
        PasteFault::Unusable => (
            "This card cannot be used.",
            "It may have been damaged or changed on the way. Ask for a new card. If it happens again, something is wrong with your friend’s app.",
        ),
        PasteFault::TrailingBytes => (
            "There is extra text after the card.",
            "Remove what comes after it and try again.",
        ),
        PasteFault::Closed => return CLOSED,
    };
    Notice {
        tone: Tone::Danger,
        title,
        text,
    }
}

/// The words of a refused add. The design gives the record mismatch (its
/// second sentence names the contact card, not the link, which is not built),
/// the store and the entry out of date; the rest are not in the design.
#[must_use]
pub const fn add_fault(fault: AddFault) -> Notice {
    match fault {
        AddFault::RecordsDidNotCheck => Notice {
            tone: Tone::Danger,
            title: "This result could not be trusted.",
            text: "Nobody was added. Ask for the person’s contact card instead.",
        },
        AddFault::OwnAccount => Notice {
            tone: Tone::Warn,
            title: "That is your own account.",
            text: "Choose someone else.",
        },
        AddFault::Gone => Notice {
            tone: Tone::Warn,
            title: "This entry is out of date.",
            text: "Search again. The person may have changed their username.",
        },
        AddFault::Unreachable => TRANSPORT,
        AddFault::Refused => Notice {
            tone: Tone::Warn,
            title: "The node did not answer for this account.",
            text: "Try again later.",
        },
        AddFault::DeviceRemoved => Notice {
            tone: Tone::Danger,
            title: "This device was removed from your account.",
            text: "Close Pigeon Swarm. This device cannot use the account any more.",
        },
        AddFault::Store => Notice {
            tone: Tone::Danger,
            title: "Could not save the contact.",
            text: "Free some space or restart the app, then try again.",
        },
        AddFault::Closed => CLOSED,
        AddFault::Unclassified => Notice {
            tone: Tone::Warn,
            title: "The contact was not added.",
            text: "Try again.",
        },
    }
}

/// The title of the column that shares the own card.
pub const YOUR_CARD: &str = "Your contact card";
/// The line while the card is made. Not in the design.
pub const CARD_LOADING: &str = "Getting your card…";
/// How to copy it: the client cannot write to the pasteboard. Not in the
/// design, which draws a "Copy card text" button.
pub const COPY_HINT: &str =
    "Click the card to select it, then press ⌘C. Send it to the person you want to talk to.";
/// The line after a copy. Not in the design.
pub const COPIED: &str = "Copied. Send it to the person you want to talk to.";
/// "Try again" after the card could not be made.
pub const TRY_AGAIN: &str = "Try again";
/// "Scan a code".
pub const SCAN: &str = "Scan a code";

/// The words of a card that could not be made. Not in the design, but the
/// node that does not answer.
#[must_use]
pub const fn card_fault(fault: CardFault) -> Notice {
    match fault {
        CardFault::NotOpen => Notice {
            tone: Tone::Danger,
            title: "Your account is not open.",
            text: "Close Pigeon Swarm and start it again with a new profile folder.",
        },
        CardFault::Unreachable => TRANSPORT,
        CardFault::Refused => Notice {
            tone: Tone::Warn,
            title: "Your node does not hold your keys yet.",
            text: "Try again later.",
        },
        CardFault::Closed => CLOSED,
        CardFault::Unclassified => Notice {
            tone: Tone::Warn,
            title: "Your card could not be made.",
            text: "Try again.",
        },
    }
}
