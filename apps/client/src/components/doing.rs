// SPDX-License-Identifier: AGPL-3.0-only
//! What the app is doing for the person now, or the one answer it reads aloud,
//! in words on the screen.
//!
//! It is the status region of a dialog, of the notice of a change or of a page
//! with no chat (point 11 of section 3 of the security rules of the desktop
//! client): it is in the page before the work starts, so the words are spoken
//! once when they come. It takes one of the works below and nothing else, so no
//! caller can put a name, a text of a person or a control in it: a new text
//! that is read aloud is a new entry here. While the work runs the words stand
//! still: nothing moves and no timer runs.

use dioxus::prelude::*;

use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::text::first_run::{names, restore};
use crate::text::history::erase;
use crate::text::notices::{answer, unreadable};
use crate::text::requests::{accept, request};
use crate::text::shell::{add, alias, device_name, name};
use crate::text::username::ends;
use crate::text::{Key, NoArgs};

/// A call that the person started and that says what it does while it runs, or
/// the answer to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// A contact is being added.
    AddingContact,
    /// An alias is being saved.
    SavingAlias,
    /// The name of an own device is being saved.
    SavingDeviceName,
    /// A change of the own username is being sent.
    SendingUsername,
    /// The account library said that the number the person typed matches.
    NumbersMatched,
    /// The answer to a change of the own devices is being saved.
    SavingAnswer,
    /// The notices are read again: that change no longer waits.
    ReadingNotices,
    /// The node is asked for the account of a recovery seed.
    LookingForAccount,
    /// The names of a new account are being saved.
    SavingNames,
    /// A message request is being accepted.
    AcceptingRequest,
    /// The history of a chat is being deleted.
    DeletingHistory,
    /// Another contact with a name like the one of the open question came, and
    /// the press was held. The note of the question says it on the screen.
    NameCameLate,
}

/// The region: the words of `now`, or nothing.
#[component]
pub fn Doing(now: Option<Work>) -> Element {
    let words = texts();
    rsx! {
        div { class: if now == Some(Work::NameCameLate) { "doing apart" } else { "doing" }, role: "status",
            match now {
                Some(Work::AddingContact) => rsx! {
                    p { "{words.plain(add::ADDING)}" }
                },
                Some(Work::SavingAlias) => rsx! {
                    p { "{words.plain(alias::SAVING)}" }
                },
                Some(Work::SavingDeviceName) => rsx! {
                    p { "{words.plain(device_name::SAVING)}" }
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
                Some(Work::SavingAnswer) => with_a_clock(answer::SAVING),
                Some(Work::ReadingNotices) => with_a_clock(unreadable::READING),
                Some(Work::LookingForAccount) => rsx! {
                    p { "{words.plain(restore::LOOKING_BODY)}" }
                },
                Some(Work::SavingNames) => rsx! {
                    p { "{words.plain(names::SAVING)}" }
                },
                Some(Work::AcceptingRequest) => rsx! {
                    p { "{words.plain(accept::ACCEPTING)}" }
                },
                Some(Work::DeletingHistory) => rsx! {
                    p { "{words.plain(erase::DELETING)}" }
                },
                Some(Work::NameCameLate) => rsx! {
                    p { class: "for-assistive", "{words.plain(name::LATE_TITLE)}" }
                },
                None => rsx! {},
            }
        }
    }
}

/// The words of a wait over the answers of a notice, with the clock.
fn with_a_clock(said: Key<NoArgs>) -> Element {
    let words = texts();
    rsx! {
        p { class: "notice-running",
            Icon { name: IconName::Clock, size: IconSize::Px17 }
            span { "{words.plain(said)}" }
        }
    }
}
