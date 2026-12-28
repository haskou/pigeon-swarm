// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog that gives a contact an alias only the user sees ("Contacts /
//! set an alias").
//!
//! - It is the dialog of every local name (`name_dialog`).
//! - The field starts with the name the contact was shown by when the dialog
//!   opened, when it has one.
//! - The name is untrusted: it stands in a box of its own, with the account
//!   number.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::name_dialog::{NameDialog, NameWords};
use super::parts::{ContactWho, beside_number};
use crate::components::doing::Work;
use crate::model::shell::Alias;
use crate::model::shell::strings::alias::alias_fault;
use crate::port::chat::ContactLine;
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
        NameDialog {
            words: NameWords { title: key::SET, field: key::FIELD, help: key::HELP },
            form: FieldForm::Alias,
            cancel: ShellControl::AliasCancel,
            start: beside_number(&with.name),
            refused: fault.map(alias_fault),
            saving: busy.then_some(Work::SavingAlias),
            ContactWho { subject: with, trust: row.trust }
        }
    }
}
