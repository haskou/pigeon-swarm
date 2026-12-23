// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmation of deleting a contact ("Contacts / delete a contact").
//!
//! - Nothing is deleted before "Delete contact", and the confirmation names
//!   the contact. "Cancel" comes first and has the focus; the backdrop and
//!   the cross cancel too. Nothing is confirmed by a timer.
//! - The contact's name is untrusted: it is isolated where the messages put
//!   it, in the title and in both sentences.
//! - A failed deletion stays on the confirmation with its reason, and the
//!   same button tries again.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::parts::{LockWhile, PersonNote};
use super::{Desk, Fixed, parts::LineView};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::texts::texts;
use crate::model::first_run::strings::Tone;
use crate::model::shell::Removal;
use crate::model::shell::strings::delete::delete_fault;
use crate::model::shell::strings::{Line, PersonNotice};
use crate::port::chat::{ContactLine, DeleteFault};
use crate::screens::first_run::NoticeBox;
use crate::text::shell::delete as key;
use crate::text::{Named, UserText};

/// The dialog of the deletion in its state `removal`. `rows` are the
/// contacts of the list: the dialog names the one it asks about, and a
/// contact the list no longer holds has no dialog.
#[component]
pub fn DeleteModal(removal: Removal, rows: Vec<ContactLine>) -> Element {
    let (with, fault, busy) = match removal {
        Removal::Asking { with, fault } => (with, fault, false),
        Removal::Deleting { with, .. } => (with, None, true),
    };
    let Some(row) = rows.into_iter().find(|row| row.account == with) else {
        return rsx! {};
    };
    rsx! {
        Ask { name: UserText::new(row.name.text().to_owned()), fault, busy }
    }
}

/// "Delete {name}?"; `fault` says why the last try failed.
#[component]
fn Ask(name: UserText, fault: Option<DeleteFault>, busy: bool) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let cancel = ShellControl::DeleteCancel.form().unwrap_or_default();
    let note = PersonNotice::new(
        Tone::Warn,
        Line::Named(key::NOTE_TITLE),
        Line::Named(key::NOTE_TEXT),
    );
    rsx! {
        Dialog {
            title: words.attribute(key::TITLE, &Named, &[name.clone()]),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::DeleteCancel),
            step: u8::from(busy),
            actions: rsx! {
                LockWhile { waiting: busy }
                ActionButton {
                    form: cancel,
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::CANCEL),
                    autofocus: true,
                }
                ActionButton {
                    form: ShellControl::DeleteConfirm.form().unwrap_or_default(),
                    kind: ButtonKind::Danger,
                    label: words.plain(key::CONFIRM),
                    busy,
                }
            },
            p {
                LineView { line: Line::Named(key::BODY), name: name.clone() }
            }
            PersonNote { notice: note, name }
            if let Some(fault) = fault {
                NoticeBox { notice: delete_fault(fault) }
            }
        }
        Fixed { control: ShellControl::DeleteCancel }
        Fixed { control: ShellControl::DeleteConfirm }
    }
}
