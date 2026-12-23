// SPDX-License-Identifier: AGPL-3.0-only
//! What the app is doing for the person now, or the one answer it reads aloud,
//! in words on the screen.
//!
//! It is the status region of a dialog or of a page with no chat (point 11 of
//! section 3 of the security rules of the desktop client): it is in the page
//! before the work starts, so the words are spoken once when they come. It
//! takes one of the works below and nothing else, so no caller can put a name,
//! a text of a person or a control in it: a new text that is read aloud is a
//! new entry here. While the work runs the words stand still: nothing moves
//! and no timer runs.

use dioxus::prelude::*;

use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::text::requests::request;
use crate::text::shell::{add, alias};
use crate::text::username::ends;

/// A call that the person started and that says what it does while it runs, or
/// the answer to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// A contact is being added.
    AddingContact,
    /// An alias is being saved.
    SavingAlias,
    /// A change of the own username is being sent.
    SendingUsername,
    /// The account library said that the number the person typed matches.
    NumbersMatched,
}

/// The region: the words of `now`, or nothing.
#[component]
pub fn Doing(now: Option<Work>) -> Element {
    let words = texts();
    rsx! {
        div { class: "doing", role: "status",
            match now {
                Some(Work::AddingContact) => rsx! {
                    p { "{words.plain(add::ADDING)}" }
                },
                Some(Work::SavingAlias) => rsx! {
                    p { "{words.plain(alias::SAVING)}" }
                },
                Some(Work::SendingUsername) => rsx! {
                    Note {
                        kind: NoteKind::Info,
                        title: words.plain(ends::SENDING_TITLE),
                        text: words.plain(ends::SENDING_TEXT),
                    }
                },
                Some(Work::NumbersMatched) => rsx! {
                    p { "{words.plain(request::MATCHED_TITLE)}" }
                },
                None => rsx! {},
            }
        }
    }
}
