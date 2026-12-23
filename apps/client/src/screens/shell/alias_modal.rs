// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog that gives a contact an alias only the user sees ("Contacts /
//! set an alias").
//!
//! - Nothing is saved before "Save"; "Cancel", the backdrop and the cross
//!   close the dialog, and the field has the focus.
//! - The field starts with the name the contact is shown by now, when it has
//!   one. The title and the help name the contact by the name it chose, never
//!   by the alias; the help says that the contact keeps that name.
//! - The names are untrusted: each is isolated where the messages put it.
//! - A refused save stays on the dialog with its reason, in the help of the
//!   field when the text is what is wrong and in a note when the alias could
//!   not be stored, and the same button tries again.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::LockWhile;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::{Doing, Work};
use crate::components::field::{Field, FieldState};
use crate::components::texts::texts;
use crate::model::shell::Alias;
use crate::model::shell::strings::alias::{AliasPlaced, alias_fault};
use crate::port::chat::{AliasFault, ContactLine};
use crate::screens::first_run::NoticeBox;
use crate::text::shell::alias as key;
use crate::text::{Named, UserText};

/// The dialog of the alias in its state `alias`. `rows` are the contacts of
/// the list: the dialog names the one it asks about, and a contact the list no
/// longer holds has no dialog.
#[component]
pub fn AliasModal(alias: Alias, rows: Vec<ContactLine>) -> Element {
    let (with, fault, busy) = match alias {
        Alias::Asking { with, fault } => (with, fault, false),
        Alias::Saving { with, .. } => (with, None, true),
    };
    let Some(row) = rows.into_iter().find(|row| row.account == with) else {
        return rsx! {};
    };
    let name = UserText::new(row.name.text().to_owned());
    let start = row.name.is_named().then_some(name);
    let chose = UserText::new(row.chosen.as_ref().unwrap_or(&row.name).text().to_owned());
    rsx! {
        Ask { chose, start, fault, busy }
    }
}

/// "Alias for {name}"; `chose` is the name the contact chose, which the title
/// and the help name, `start` is what the field holds when the dialog opens,
/// and `fault` says why the last save failed.
#[component]
fn Ask(chose: UserText, start: Option<UserText>, fault: Option<AliasFault>, busy: bool) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let cancel = ShellControl::AliasCancel.form().unwrap_or_default();
    let (wrong, note) = match fault.map(alias_fault) {
        Some(AliasPlaced::Help(help)) => (Some(help), None),
        Some(AliasPlaced::Note(notice)) => (None, Some(notice)),
        None => (None, None),
    };
    let help = wrong.map_or_else(
        || words.attribute(key::HELP, &Named, &[chose.clone()]),
        |help| words.plain(help),
    );
    let state = if wrong.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        Dialog {
            title: words.attribute(key::TITLE, &Named, &[chose]),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::AliasCancel),
            step: u8::from(busy),
            actions: rsx! {
                LockWhile { waiting: busy }
                ActionButton {
                    form: cancel,
                    kind: ButtonKind::Ghost,
                    label: words.plain(key::CANCEL),
                }
                Button {
                    kind: ButtonKind::Primary,
                    label: words.plain(key::SAVE),
                    form: FieldForm::Alias.form(),
                    busy,
                }
            },
            form {
                id: FieldForm::Alias.form(),
                class: "add-form",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Alias, &event),
                Field {
                    name: FieldForm::Alias.field(),
                    label: words.plain(key::FIELD),
                    help,
                    value: start,
                    state,
                    autofocus: true,
                }
            }
            Doing { now: busy.then_some(Work::SavingAlias) }
            if let Some(notice) = note {
                NoticeBox { notice }
            }
        }
        Fixed { control: ShellControl::AliasCancel }
    }
}
