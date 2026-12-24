// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the account data on a removed device: the question over the
//! notice, the page while it runs, and the page of an end that left something.
//!
//! "Keep it" comes first and has the focus, and the close button, the backdrop
//! and the Escape key give it too. The answer that deletes stands under a
//! password field, away from the button that asked. It is no answer to Enter in
//! that field: the first submit button of its form is hidden and off, and the
//! webview submits a form with Enter through its first button only. No button
//! takes a press before the question stood for [`ANSWER_WAIT`].
//!
//! What the last try said is read with "Keep it", which describes it. When the
//! key of this device is gone no password can be checked: the field and the
//! button that deletes are gone, and the dialog names the folder. No control
//! opens or deletes that folder.

use dioxus::prelude::*;

use super::{Fixed, Reader, RemovedControl};
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::field::FieldState;
use crate::components::gate::{AlertTone, Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::model::first_run::strings::Tone;
use crate::model::removed::Question;
use crate::model::removed::deletion::offers_continue;
use crate::model::removed::strings::{self as said, EndWords, Said};
use crate::port::deletion::DeletionEnd;
use crate::screens::first_run::forms::PASSWORD;
use crate::screens::first_run::{BackendHandle, NoticeBox};
use crate::text::UserText;
use crate::text::common::words as common;
use crate::text::first_run::unlock as unlock_key;
use crate::text::removed::delete as key;

/// The id of the form with the password.
pub const DELETE_FORM: &str = "removed-delete-form";

/// The id of what the question says of the last try.
const REFUSED_ID: &str = "removed-delete-refused";

/// The profile folder as the start of the app found it, for the words on how to
/// delete it by hand. `None` when it cannot be drawn as it is.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileFolder(pub Option<UserText>);

/// The row of the notice that offers the deletion. Its button opens the
/// question and deletes nothing.
#[component]
pub(super) fn DeleteOffer() -> Element {
    let words = texts();
    rsx! {
        div { class: "below-form offer-row",
            div { class: "offer-words",
                p { class: "settings-card-strong", "{words.plain(key::OFFER_TITLE)}" }
                p { class: "note-text", "{words.plain(key::OFFER_TEXT)}" }
            }
            Opener {
                form: RemovedControl::Offer.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::ACTION),
            }
            Fixed { control: RemovedControl::Offer }
        }
    }
}

/// The question `question`.
#[component]
pub(super) fn DeleteDialog(question: Question) -> Element {
    let reader = use_context::<Reader>();
    let words = texts();
    let refused = question.refused.map(said::refused);
    let keep = rsx! {
        Button {
            kind: ButtonKind::Primary,
            label: words.plain(key::KEEP),
            form: RemovedControl::Keep.form(),
            autofocus: true,
            waiting: question.waiting,
            described: refused.map(|_| REFUSED_ID.to_owned()),
        }
    };
    let asks = question.takes_a_password();
    let (in_the_body, in_the_foot) = if asks {
        (Some(keep), None)
    } else {
        (None, Some(keep))
    };
    rsx! {
        Dialog {
            title: words.plain(key::TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: RemovedControl::Keep.form().unwrap_or_default(),
            on_escape: move |()| reader.press(RemovedControl::Keep),
            scrolls: !asks,
            foot_start: true,
            actions: in_the_foot,
            p { "{words.plain(key::BODY)}" }
            if asks {
                p { "{words.plain(key::COPY_TEXT)}" }
            }
            p { class: "note-text", "{words.plain(key::NOTE)}" }
            if let Some(keep) = in_the_body {
                Footer { start: keep }
            }
            div { class: "below-form stack",
                if let Some(refused) = refused {
                    div { id: REFUSED_ID, class: "stack", Refused { said: refused } }
                }
                if asks {
                    ConfirmForm { question }
                } else {
                    ByHand {}
                }
            }
        }
        if question.waiting {
            QuestionWait {}
        }
        Fixed { control: RemovedControl::Keep }
    }
}

/// The password, and the button that deletes. It is a new form at each try, as
/// its dialog is a new one, so its field is empty then.
#[component]
fn ConfirmForm(question: Question) -> Element {
    let reader = use_context::<Reader>();
    let words = texts();
    let fault = question.refused.is_some_and(said::is_a_fault_of_the_field);
    rsx! {
        form {
            id: DELETE_FORM,
            // The button is drawn off while the field is empty.
            class: "stack gated",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                reader.confirm(&event);
            },
            // What Enter in the field presses.
            button { r#type: "submit", disabled: true, hidden: true }
            SecretField {
                name: PASSWORD,
                label: words.plain(unlock_key::PASSWORD_LABEL),
                shape: SecretShape::Password,
                revealed: question.revealed,
                reveal_name: words.plain(common::SHOW_PASSWORD),
                ontoggle: move |()| reader.press(RemovedControl::Reveal),
                state: if fault { FieldState::Error } else { FieldState::Ready },
                notes: question.refused.map(|_| REFUSED_ID),
            }
            Footer {
                start: rsx! {
                    Button {
                        kind: ButtonKind::Danger,
                        label: words.plain(key::ACTION),
                        waiting: question.waiting,
                    }
                },
            }
        }
    }
}

/// Why the last try deleted nothing.
#[component]
fn Refused(said: Said) -> Element {
    let words = texts();
    let title = rsx! {
        p { class: "settings-card-strong", "{words.plain(key::REFUSED_TITLE)}" }
    };
    match said {
        Said::Whole(notice) => rsx! {
            NoticeBox { notice }
        },
        Said::Cause(notice) | Said::ByHand(notice) => rsx! {
            {title}
            NoticeBox { notice }
        },
        Said::Memory(memory) => rsx! {
            {title}
            Note {
                kind: NoteKind::Warn,
                title: words.plain(unlock_key::MEMORY_TITLE),
                text: words.words(unlock_key::MEMORY_SHORT, &memory),
            }
        },
    }
}

/// What to do when no password can be checked. Without a folder to name there is
/// no advice to delete one.
#[component]
fn ByHand() -> Element {
    let words = texts();
    let folder = profile_folder();
    rsx! {
        p { "{words.plain(key::LOST_TEXT)}" }
        if let Some(folder) = folder {
            p { "{words.plain(key::LOST_BY_HAND)}" }
            FolderBox { folder }
        }
    }
}

/// The profile folder, when it can be drawn as it is.
pub(crate) fn profile_folder() -> Option<UserText> {
    try_use_context::<ProfileFolder>().and_then(|folder| folder.0)
}

/// The profile folder `folder` under its label, as text: no control opens it.
#[component]
pub(crate) fn FolderBox(folder: UserText) -> Element {
    const LABEL: &str = "profile-folder-label";
    let words = texts();
    rsx! {
        div { class: "code-box",
            span { class: "code-label", id: LABEL, "{words.plain(key::LOST_FOLDER)}" }
            div {
                class: "code-value folder",
                dir: "ltr",
                tabindex: "0",
                "aria-labelledby": LABEL,
                span { "{folder.as_str()}" }
            }
        }
    }
}

/// Ends the wait of the question. It is gone with its question, so one that is
/// opened again waits as long again.
#[component]
fn QuestionWait() -> Element {
    let backend = use_context::<BackendHandle>().0;
    let reader = use_context::<Reader>();
    use_hook(move || {
        spawn(async move {
            backend.pause(ANSWER_WAIT).await;
            reader.stood();
        })
    });
    rsx! {}
}

/// The page while the data is deleted. It has no control: nothing stops it.
#[component]
pub(super) fn DeletingPage() -> Element {
    rsx! {
        div { class: "stage",
            main { class: "window", DeletingCard {} }
        }
    }
}

/// What the page says while account data is deleted.
#[component]
pub(crate) fn DeletingCard() -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Broad,
            h1 {
                class: "gate-title gate-alert busy",
                tabindex: "-1",
                autofocus: true,
                "aria-describedby": "removed-delete-busy",
                Icon { name: IconName::Clock, size: IconSize::Px24 }
                span { "{words.plain(key::BUSY_TITLE)}" }
            }
            div { id: "removed-delete-busy",
                GateText { text: words.plain(key::BUSY_TEXT) }
            }
        }
    }
}

/// The page of the end `end`, with its ways on.
#[component]
pub(super) fn EndedPage(end: DeletionEnd) -> Element {
    let goes_on = offers_continue(end);
    let form = |control: RemovedControl, offered: bool| control.form().filter(|_| offered);
    rsx! {
        div { class: "stage",
            main { class: "window",
                EndCard {
                    page: said::end(end),
                    said: "removed-delete-said",
                    again: form(RemovedControl::Again, !goes_on),
                    goes_on: form(RemovedControl::Continue, goes_on),
                    close: form(RemovedControl::Close, !goes_on),
                }
                for control in [RemovedControl::Continue, RemovedControl::Again, RemovedControl::Close] {
                    Fixed { control }
                }
            }
        }
    }
}

/// What the page of an end says, `page`, and the buttons of its ways on: each
/// submits the form that its name holds, and one with no form is not drawn. The
/// last button has the focus, and the words of the page, with the id `said`,
/// describe it.
#[component]
pub(crate) fn EndCard(
    page: EndWords,
    said: &'static str,
    again: Option<&'static str>,
    goes_on: Option<&'static str>,
    close: Option<&'static str>,
) -> Element {
    let words = texts();
    let tone = match page.tone {
        Tone::Danger => AlertTone::Danger,
        Tone::Warn | Tone::Info => AlertTone::Warn,
    };
    let button = |form: &'static str, label, main: bool| {
        rsx! {
            Button {
                kind: if main { ButtonKind::Primary } else { ButtonKind::Neutral },
                label: words.plain(label),
                form,
                autofocus: main,
                described: main.then(|| said.to_owned()),
            }
        }
    };
    let first = close.map(|form| button(form, unlock_key::CLOSE_APP_LABEL, false));
    let last = again
        .map(|form| button(form, common::TRY_AGAIN, true))
        .or_else(|| goes_on.map(|form| button(form, common::CONTINUE, true)));
    rsx! {
        GateCard { width: GateWidth::Broad,
            div { id: said, class: "stack",
                GateAlert { text: words.plain(page.title), tone }
                if let Some(text) = page.text {
                    GateText { text: words.plain(text) }
                }
                if let Some(notice) = page.notice {
                    NoticeBox { notice }
                }
            }
            Footer { start: first, end: last }
        }
    }
}
