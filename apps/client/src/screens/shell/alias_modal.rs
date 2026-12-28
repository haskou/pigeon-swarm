// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog that gives a contact an alias only the user sees ("Contacts /
//! set an alias").
//!
//! - Nothing is saved before "Save"; "Cancel", the backdrop and the cross
//!   close the dialog, and the field has the focus.
//! - The field starts with the name the contact was shown by when the dialog
//!   opened, when it has one.
//! - The name is untrusted: it stands in a box of its own, with the account
//!   number, and in no title, button or sentence.
//! - A refused save stays on the dialog with its reason, in the help of the
//!   field when the text is what is wrong and in a note when the alias could
//!   not be stored, and the same button tries again.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::{ContactWho, LockWhile, WHO_ID};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::{Doing, Work};
use crate::components::field::{Field, FieldState};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::shell::strings::alias::{AliasPlaced, alias_fault};
use crate::model::shell::{Alias, Subject};
use crate::port::chat::{AliasFault, ContactLine, Trust};
use crate::text::UserText;
use crate::text::shell::alias as key;

/// The dialog of the alias in its state `alias`. `rows` are the contacts of
/// the list: a contact the list no longer holds has no dialog.
#[component]
pub fn AliasModal(alias: Alias, rows: Vec<ContactLine>) -> Element {
    let (with, fault, busy) = match alias {
        Alias::Asking { with, fault } => (with, fault, false),
        Alias::Saving { with, .. } => (with, None, true),
    };
    let Some(row) = rows.into_iter().find(|row| row.account == with.account) else {
        return rsx! {};
    };
    rsx! {
        Ask { with, trust: row.trust, fault, busy }
    }
}

/// "Set alias", for the contact `with`; `trust` is the trust in its keys now, and
/// `fault` says why the last save failed.
#[component]
fn Ask(with: Subject, trust: Trust, fault: Option<AliasFault>, busy: bool) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let cancel = ShellControl::AliasCancel.form().unwrap_or_default();
    let (wrong, note) = match fault.map(alias_fault) {
        Some(AliasPlaced::Help(help)) => (Some(help), None),
        Some(AliasPlaced::Note(notice)) => (None, Some(notice)),
        None => (None, None),
    };
    let help = words.plain(wrong.unwrap_or(key::HELP));
    let start = with
        .name
        .is_named()
        .then(|| UserText::new(with.name.text().to_owned()));
    let state = if wrong.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        Dialog {
            title: words.plain(key::SET),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::AliasCancel),
            step: u8::from(busy),
            about: WHO_ID,
            scrolls: true,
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
            ContactWho { subject: with, trust }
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
