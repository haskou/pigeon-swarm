// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog that takes a name only this device keeps, for a contact
//! (`alias_modal`) and for an own device (`device_name`).
//!
//! - Nothing is saved before "Save"; "Cancel", the backdrop and the cross
//!   close the dialog, and the field has the focus.
//! - The dialog says who or what is named in the box that the caller draws: a
//!   name stands in no title, button or sentence.
//! - A refused save stays on the dialog with its reason, in the help of the
//!   field when the text is what is wrong and in a note when the name could
//!   not be stored. The text stays in the field, and the same button tries
//!   again.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::{LockWhile, WHO_ID};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::{Doing, Work};
use crate::components::field::{Field, FieldState};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::shell::strings::alias::NamePlaced;
use crate::text::shell::alias as key;
use crate::text::{Key, NoArgs, UserText};

/// The words of a name dialog.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NameWords {
    /// The title.
    pub title: Key<NoArgs>,
    /// The label of the field.
    pub field: Key<NoArgs>,
    /// The help of the field: who sees the name.
    pub help: Key<NoArgs>,
}

/// The dialog. `form` is its field and `cancel` its safe answer; the field
/// starts with `start`. `refused` says why the last save failed. While `saving`
/// is set the save runs, and its words are read aloud. `children` is what the
/// box says is named.
#[component]
pub fn NameDialog(
    words: NameWords,
    form: FieldForm,
    cancel: ShellControl,
    start: Option<UserText>,
    refused: Option<NamePlaced>,
    saving: Option<Work>,
    children: Element,
) -> Element {
    let desk = use_context::<Desk>();
    let says = texts();
    let dismiss = cancel.form().unwrap_or_default();
    let busy = saving.is_some();
    let (wrong, note) = match refused {
        Some(NamePlaced::Help(help)) => (Some(help), None),
        Some(NamePlaced::Note(notice)) => (None, Some(notice)),
        None => (None, None),
    };
    let state = if wrong.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        Dialog {
            title: says.plain(words.title),
            backdrop: Backdrop::SeeThrough,
            dismiss,
            on_escape: move |()| desk.press(cancel),
            step: u8::from(busy),
            about: WHO_ID,
            scrolls: true,
            actions: rsx! {
                LockWhile { waiting: busy }
                ActionButton {
                    form: dismiss,
                    kind: ButtonKind::Ghost,
                    label: says.plain(key::CANCEL),
                }
                Button {
                    kind: ButtonKind::Primary,
                    label: says.plain(key::SAVE),
                    form: form.form(),
                    busy,
                }
            },
            {children}
            form {
                id: form.form(),
                class: "add-form",
                onsubmit: move |event: FormEvent| desk.submit(form, &event),
                Field {
                    name: form.field(),
                    label: says.plain(words.field),
                    help: says.plain(wrong.unwrap_or(words.help)),
                    value: start,
                    state,
                    autofocus: true,
                }
            }
            Doing { now: saving }
            if let Some(notice) = note {
                // Low in the body, so the box that scrolls shows it.
                div { class: "asked-again",
                    NoticeBox { notice }
                }
            }
        }
        Fixed { control: cancel }
    }
}
