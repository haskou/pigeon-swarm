// SPDX-License-Identifier: AGPL-3.0-only
//! What to do when somebody else may have the recovery seed. A notice and the
//! page Security and recovery lead here, and both draw the same `GuideParts`.
//! It offers no button that makes an account: a new one needs a folder of its
//! own, which only the start of the app can name. It never shows the seed and
//! never asks for it.

use dioxus::prelude::*;

use super::{NoticeControl, NoticesDoor};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::EscapeScope;
use crate::components::gate::{Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::icon::IconName;
use crate::components::note::{Note, NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::text::Message;
use crate::text::common::words as common;
use crate::text::notices::guide as key;
#[cfg(test)]
use crate::text::{Key, NoArgs};

/// Every text of `GuideParts`, in the order of the page.
#[cfg(test)]
pub(crate) const PARTS_IN_ORDER: [Key<NoArgs>; 15] = [
    key::NEW_TITLE,
    key::NEW_TEXT,
    key::OLD_TITLE,
    key::OLD_TEXT,
    key::HOW_TITLE,
    key::HOW_TEXT,
    key::LOSE_TITLE,
    key::LOSE_CONTACTS_TITLE,
    key::LOSE_CONTACTS_TEXT,
    key::LOSE_USERNAME_TITLE,
    key::LOSE_USERNAME_TEXT,
    key::LOSE_HISTORY_TITLE,
    key::LOSE_HISTORY_TEXT,
    key::CHECK_TITLE,
    key::CHECK_TEXT,
];

/// The guide. `answered` says that it follows the stored answer "not me";
/// otherwise a link led here, and Escape leads back.
#[component]
pub fn SeedGuide(answered: bool) -> Element {
    let door = use_context::<NoticesDoor>();
    let leave = move |()| door.tell(NoticeControl::LeaveGuide.event(0));
    if answered {
        return rsx! {
            GuideCard { answered }
        };
    }
    rsx! {
        EscapeScope { active: true, on_escape: leave,
            GuideCard { answered }
        }
    }
}

/// The guide itself, under the title of the page that shows it: what protects,
/// what goes on, how to make a new account, what it costs, and what to tell the
/// contacts.
#[component]
pub(crate) fn GuideParts() -> Element {
    let words = texts();
    rsx! {
        Note {
            kind: NoteKind::Danger,
            title: words.plain(key::NEW_TITLE),
            text: words.plain(key::NEW_TEXT),
        }
        Note {
            kind: NoteKind::Warn,
            title: words.plain(key::OLD_TITLE),
            text: words.plain(key::OLD_TEXT),
        }
        Part { title: words.plain(key::HOW_TITLE),
            GateText { text: words.plain(key::HOW_TEXT) }
        }
        Part { title: words.plain(key::LOSE_TITLE),
            Loss {
                what: words.plain(key::LOSE_CONTACTS_TITLE),
                text: words.plain(key::LOSE_CONTACTS_TEXT),
            }
            Loss {
                what: words.plain(key::LOSE_USERNAME_TITLE),
                text: words.plain(key::LOSE_USERNAME_TEXT),
            }
            Loss {
                what: words.plain(key::LOSE_HISTORY_TITLE),
                text: words.plain(key::LOSE_HISTORY_TEXT),
            }
        }
        Part { title: words.plain(key::CHECK_TITLE),
            GateText { text: words.plain(key::CHECK_TEXT) }
        }
    }
}

/// A part of the guide: its heading, and what it says.
#[component]
fn Part(title: Message, children: Element) -> Element {
    rsx! {
        section { class: "guide-part",
            h2 { class: "notice-part-title", "{title}" }
            {children}
        }
    }
}

/// One thing that a new account does not have, and why.
#[component]
fn Loss(what: Message, text: Message) -> Element {
    rsx! {
        div { class: "guide-loss",
            h3 { class: "notice-part-title", "{what}" }
            GateText { text }
        }
    }
}

/// The card of the guide.
#[component]
fn GuideCard(answered: bool) -> Element {
    let words = texts();
    let (kind, label) = if answered {
        (ButtonKind::Primary, common::CONTINUE)
    } else {
        (ButtonKind::Neutral, common::BACK)
    };
    rsx! {
        GateCard { width: GateWidth::Broad,
            if answered {
                NoteLine {
                    kind: NoteKind::Info,
                    icon: IconName::Check,
                    text: words.plain(key::SAVED),
                }
            }
            // The Escape scope around the card has the focus of the other case.
            GateAlert { text: words.plain(key::TITLE), focus: answered }
            GuideParts {}
            Footer {
                end: rsx! {
                    ActionButton {
                        form: NoticeControl::LeaveGuide.form(),
                        kind,
                        label: words.plain(label),
                    }
                },
            }
        }
    }
}
