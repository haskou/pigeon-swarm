// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmation of deleting a contact ("Contacts / delete a contact").
//!
//! - Nothing is deleted before "Delete contact". "Cancel" comes first and has
//!   the focus; the backdrop and the cross cancel too. Nothing is confirmed by a
//!   timer.
//! - The contact's name is untrusted: it stands in a box of its own, with the
//!   account number, and in no title, button or sentence. The box keeps the name
//!   the question opened with; the trust in it is the one of now.
//! - A failed deletion stays on the confirmation with its reason, and the
//!   same button tries again.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::parts::{ContactWho, LockWhile, NameNoteBox, WHO_ID, late_name};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::Doing;
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::shell::strings::delete::delete_fault;
use crate::model::shell::{NoteSays, Removal, Subject};
use crate::port::chat::{ContactLine, DeleteFault, Trust};
use crate::text::shell::delete as key;

/// The dialog of the deletion in its state `removal`. `rows` are the
/// contacts of the list: a contact the list no longer holds has no dialog.
/// `says` is the note on the name.
#[component]
pub fn DeleteModal(removal: Removal, rows: Vec<ContactLine>, says: NoteSays) -> Element {
    let (with, fault, busy) = match removal {
        Removal::Asking { with, fault } => (with, fault, false),
        Removal::Deleting { with, .. } => (with, None, true),
    };
    let Some(row) = rows.into_iter().find(|row| row.account == with.account) else {
        return rsx! {};
    };
    rsx! {
        Ask { with, trust: row.trust, says, fault, busy }
    }
}

/// "Delete this contact?", about `with`; `trust` is the trust in its keys now,
/// and `fault` says why the last try failed.
#[component]
fn Ask(
    with: Subject,
    trust: Trust,
    says: NoteSays,
    fault: Option<DeleteFault>,
    busy: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let cancel = ShellControl::DeleteCancel.form().unwrap_or_default();
    rsx! {
        Dialog {
            title: words.plain(key::TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::DeleteCancel),
            step: u8::from(busy),
            about: WHO_ID,
            scrolls: true,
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
            p { "{words.plain(key::BODY)}" }
            ContactWho { subject: with, trust }
            NameNoteBox { says }
            if let Some(fault) = fault {
                NoticeBox { notice: delete_fault(fault) }
            }
            Doing { now: late_name(says, busy || fault.is_some()) }
        }
        Fixed { control: ShellControl::DeleteCancel }
        Fixed { control: ShellControl::DeleteConfirm }
    }
}
