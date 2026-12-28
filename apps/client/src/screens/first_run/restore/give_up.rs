// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a restore that can never be finished: the wait for the answer
//! of the account library, the question, the run and its end.
//!
//! The question and the pages are those of the deletion on a removed device, with
//! words of their own. The question lies over the screen that offers the
//! deletion, also when the restore led to it without that offer: "Keep it" leads
//! there.

use dioxus::prelude::*;

use super::super::handlers::{Control, Toggle};
use super::super::{Act, Flow};
use super::attempt::Failed;
use crate::components::gate::{GateCard, GateText, GateTitle, GateWidth};
use crate::components::texts::texts;
use crate::model::first_run::Setup;
use crate::model::first_run::restore::give_up::{GivingUp, fault_of};
use crate::model::removed::Question;
use crate::model::removed::deletion::offers_continue;
use crate::model::removed::strings::unfinished_restore;
use crate::port::deletion::DeletionEnd;
use crate::port::first_run::{GiveUp, GiveUpCause, RestoreLeft};
use crate::screens::removed::deletion::{DeletingCard, EndCard, QuestionDialog};
use crate::text::arguments::Counted;
use crate::text::first_run::restore as key;
use crate::text::removed::delete;

/// The way out in the state `state`.
#[component]
pub(super) fn GiveUpView(state: GivingUp) -> Element {
    match state {
        GivingUp::Checking => rsx! { Checking {} },
        // A new dialog at each try: see `Question::attempt`.
        GivingUp::Asking { why, question } => rsx! {
            for question in [question] {
                Asking { key: "{question.attempt}", why, question }
            }
        },
        GivingUp::Running { .. } => rsx! { DeletingCard { title: key::GIVE_UP_BUSY_TITLE } },
        GivingUp::Ended(end) => rsx! { Ended { end } },
    }
}

/// The library reads whether the restore can be given up. The bar has no value.
#[component]
fn Checking() -> Element {
    let words = texts();
    let title = words.plain(key::GIVE_UP_CHECKING_TITLE);
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: title.clone(), focus: true }
            GateText { text: words.plain(key::GIVE_UP_CHECKING_TEXT) }
            progress { class: "meter", "aria-label": title }
        }
    }
}

/// The question, over the screen that "Keep it" leads to.
#[component]
fn Asking(why: GiveUp, question: Question) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let (body, first, copy, note) = match why.cause {
        GiveUpCause::DeviceRemoved => (
            key::GIVE_UP_REMOVED_BODY,
            None,
            delete::COPY_TEXT,
            key::GIVE_UP_REMOVED_NOTE,
        ),
        GiveUpCause::Stuck => (
            key::GIVE_UP_STUCK_BODY,
            Some(key::GIVE_UP_STUCK_FIRST),
            key::GIVE_UP_STUCK_COPY,
            key::GIVE_UP_STUCK_NOTE,
        ),
    };
    let count = why.contacts;
    let contacts = (count > 0).then(|| words.words(key::GIVE_UP_CONTACTS, &Counted { count }));
    rsx! {
        GateCard { width: GateWidth::Regular, inert: true,
            GateTitle { text: words.plain(key::KEPT_TITLE) }
            Failed { fault: fault_of(why.cause), left: RestoreLeft::Kept, setup: Setup::StoppedRestore }
        }
        QuestionDialog {
            title: words.plain(key::GIVE_UP_QUESTION),
            keep: words.plain(key::GIVE_UP_KEEP),
            deletes: words.plain(key::GIVE_UP_ACTION),
            question,
            dismiss: Control::RestoreGiveUpKeep.form(),
            form: Control::RestoreGiveUpConfirm.form(),
            long: true,
            on_keep: move |()| flow.press(Control::RestoreGiveUpKeep),
            on_reveal: move |()| flow.toggle(Toggle::GiveUp),
            on_confirm: move |event: FormEvent| flow.submit(Control::RestoreGiveUpConfirm, &event),
            on_stood: move |()| flow.question_stood(),
            p { "{words.plain(body)}" }
            if let Some(first) = first {
                p { "{words.plain(first)}" }
            }
            if let Some(contacts) = contacts {
                p { "{contacts}" }
            }
            p { "{words.plain(copy)}" }
            p { class: "note-text", "{words.plain(note)}" }
        }
        Act { control: Control::RestoreGiveUpKeep }
    }
}

/// The page of the end `end`, with its ways on.
#[component]
fn Ended(end: DeletionEnd) -> Element {
    let goes_on = offers_continue(end);
    let form = |control: Control, offered: bool| offered.then(|| control.form());
    let ways = if goes_on {
        vec![Control::RestoreGiveUpContinue]
    } else {
        vec![Control::RestoreGiveUpAgain, Control::RestoreGiveUpClose]
    };
    rsx! {
        EndCard {
            page: unfinished_restore(end),
            said: "restore-give-up-said",
            again: form(Control::RestoreGiveUpAgain, !goes_on),
            goes_on: form(Control::RestoreGiveUpContinue, goes_on),
            close: form(Control::RestoreGiveUpClose, !goes_on),
        }
        for control in ways {
            Act { key: "{control.form()}", control }
        }
    }
}
