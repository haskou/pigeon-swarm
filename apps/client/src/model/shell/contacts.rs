// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the side column.

use super::{Main, Shell, ShellEffect};
use crate::port::chat::{AccountKey, ContactLine, ContactPage, ListFault};

/// The contacts the side column shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contacts {
    /// The rows, in the order of the port.
    pub rows: Vec<ContactLine>,
    /// How many contacts the store holds that this device cannot read.
    pub unreadable: usize,
    /// The list is read again.
    pub loading: bool,
    /// Something changed the list while a read ran: the answer of that read
    /// is dropped and the list is read once more.
    pub again: bool,
    /// Why the last read failed; the rows of the read before stay.
    pub fault: Option<ListFault>,
}

impl Contacts {
    /// No contact yet.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rows: Vec::new(),
            unreadable: 0,
            loading: false,
            again: false,
            fault: None,
        }
    }

    /// The list the page `page` holds.
    pub(super) fn replaced(page: ContactPage) -> Self {
        Self {
            rows: page.rows,
            unreadable: page.unreadable,
            loading: false,
            again: false,
            fault: None,
        }
    }
}

/// The answer of `contacts`: the rows are replaced, or the fault is kept and
/// the rows stay. The answer of a read that something overtook is dropped,
/// and the list is read again.
pub(super) fn loaded(
    shell: &Shell,
    answer: Result<ContactPage, ListFault>,
) -> (Shell, ShellEffect) {
    if shell.contacts.again {
        let next = Shell {
            contacts: Contacts {
                loading: true,
                again: false,
                ..shell.contacts.clone()
            },
            ..shell.clone()
        };
        return (next, ShellEffect::LoadContacts);
    }
    let contacts = match answer {
        Ok(page) => Contacts::replaced(page),
        Err(fault) => Contacts {
            loading: false,
            again: false,
            fault: Some(fault),
            ..shell.contacts.clone()
        },
    };
    // The details or the conversation of a contact the list no longer holds
    // show the home.
    let gone = |account| !contacts.rows.iter().any(|row| row.account == account);
    let main = match &shell.main {
        Main::Contact(details) if gone(details.account) => Main::Home,
        Main::Conversation(chat) if gone(chat.with) => Main::Home,
        Main::Contact(_) | Main::Conversation(_) | Main::Home => shell.main.clone(),
    };
    (
        Shell {
            contacts,
            main,
            ..shell.clone()
        },
        ShellEffect::None,
    )
}

/// A message from `from` came in. A sender the list does not hold reads the
/// list again; while a read runs, one more is queued after it, since the read
/// that runs may have started before the sender was added.
pub(super) fn heard_from(shell: &Shell, from: AccountKey) -> (Shell, ShellEffect) {
    if shell.holds(from) {
        return (shell.clone(), ShellEffect::None);
    }
    shell.clone().reloading()
}
