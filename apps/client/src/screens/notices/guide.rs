// SPDX-License-Identifier: AGPL-3.0-only
//! What to do when somebody else may have the recovery seed: the short form of
//! the guide. It offers no button that makes an account: a new one needs a
//! folder of its own, which only the start of the app can name.

use dioxus::prelude::*;

use super::{NoticeControl, NoticesDoor};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::EscapeScope;
use crate::components::gate::{Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::icon::IconName;
use crate::components::note::{Note, NoteKind, NoteLine};
use crate::components::texts::texts;
use crate::model::first_run::strings::FULL_SEED_GUIDE;
use crate::screens::first_run::Unbuilt;
use crate::text::Message;
use crate::text::common::words as common;
use crate::text::notices::{guide as key, not_built};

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

/// A part of the guide. The page for an account that may be compromised has the
/// same parts.
#[component]
pub(crate) fn GuidePart(title: Message, text: Message) -> Element {
    rsx! {
        section { class: "guide-part",
            h2 { class: "notice-part-title", "{title}" }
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
            Note {
                kind: NoteKind::Danger,
                title: words.plain(key::NEW_TITLE),
                text: words.plain(key::NEW_TEXT),
            }
            GuidePart { title: words.plain(key::HOW_TITLE), text: words.plain(key::HOW_TEXT) }
            GuidePart { title: words.plain(key::OLD_TITLE), text: words.plain(key::OLD_TEXT) }
            // Not built yet: the full guide for a seed that may be exposed.
            div { class: "guide-more",
                p { class: "notice-later", "{words.plain(not_built::FULL_GUIDE)}" }
                Unbuilt { part: FULL_SEED_GUIDE }
            }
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
