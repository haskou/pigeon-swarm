// SPDX-License-Identifier: AGPL-3.0-only
//! The shell model: one test per row of its table, one per refusal.

mod account;
mod add;
mod add_keys;
mod alias;
mod alike;
mod card;
mod chats;
mod composer;
mod contact_devices;
mod contacts;
mod conversation;
mod cut;
mod delivery;
mod device_name;
mod devices;
mod dialog;
mod end;
mod erase;
mod fresh;
mod full;
mod keep;
mod language;
mod link;
mod lock;
mod name_note;
mod node_account;
mod node_copy;
mod nodes;
mod official;
mod own_node;
mod page_read;
mod password;
mod pending;
mod previews;
mod profile;
mod qr;
mod removal;
mod request_texts;
mod requests;
mod saved_nodes;
mod second_send;
mod security;
mod senders;
mod shown;
mod spoken;
mod stored;
mod strangers;
mod take_slice;
mod tasks;
mod texts;
mod time;
mod unreadable_chats;
mod unsaved;
mod unsent;
mod username;
mod verify;

use super::{
    Main, Op, Outcome, PageRead, PortAnswer, Refusal, SendTicket, Shell, ShellEffect, ShellEvent,
    UserEvent,
};
use crate::port::chat::{
    AccountKey, ContactPage, HistoryFault, HistoryPosition, HistorySlice, RowKey, StartReport,
};
use crate::port::doubles::chat::{contact, me, request_texts, row};

/// What the account opens with: the own person and one contact.
fn report() -> StartReport {
    StartReport {
        me: me("Sam Rivera", "sam"),
        contacts: ContactPage {
            rows: vec![contact(1, "Ada")],
            unreadable: 0,
            more: None,
        },
        chats: Ok(Box::default()),
    }
}

/// The operation numbered `number`. The open of the account takes number 0, to
/// read the message requests.
fn op(number: u64) -> Op {
    Op::new(number)
}

/// The effect that reads the list again from its first page, as many rows as
/// `shell` shows.
fn reload(shell: &Shell) -> ShellEffect {
    ShellEffect::LoadContacts {
        keep: shell.contacts.rows.len(),
    }
}

/// The press of `event`.
fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

/// The answer `answer`.
fn port(answer: PortAnswer) -> ShellEvent {
    ShellEvent::Port(answer)
}

/// Applies `event`, which must be taken, and gives its effect.
#[track_caller]
fn moved(shell: &mut Shell, event: ShellEvent) -> ShellEffect {
    match shell.apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(refusal) => panic!("refused: {refusal:?}"),
    }
}

impl Shell {
    /// The main pane, to put a state in it that a test of a page draws. The one
    /// way a test outside the model writes what the model alone writes.
    pub(crate) const fn main_mut(&mut self) -> &mut Main {
        &mut self.main
    }

    /// The answer `answer` of the read of the open chat that runs: of the page
    /// before `older`, or of the newest one. When none runs, one is asked for first.
    #[track_caller]
    pub(crate) fn page_answer(
        &mut self,
        older: Option<HistoryPosition>,
        answer: Result<HistorySlice, HistoryFault>,
    ) -> ShellEvent {
        let chat = self.chat().expect("a chat is open");
        let running = if older.is_some() {
            chat.older_read
        } else {
            chat.newest_read
        };
        let read = if let Some(op) = running {
            PageRead {
                with: chat.with,
                opening: chat.opening,
                op,
                older,
            }
        } else {
            let ShellEffect::LoadPage(read) = self.ask_page(older) else {
                panic!("no read of a page");
            };
            read
        };
        port(PortAnswer::PageLoaded { read, answer })
    }
}

/// Applies [`Shell::page_answer`], which must be taken, and gives its effect.
#[track_caller]
fn page_comes(
    shell: &mut Shell,
    older: Option<HistoryPosition>,
    answer: Result<HistorySlice, HistoryFault>,
) -> ShellEffect {
    let event = shell.page_answer(older, answer);
    moved(shell, event)
}

/// The page that `effect` asks for: of whose chat, and before which place.
#[track_caller]
fn page_asked(effect: &ShellEffect) -> (AccountKey, Option<HistoryPosition>) {
    let ShellEffect::LoadPage(read) = effect else {
        panic!("no read of a page: {effect:?}");
    };
    (read.with, read.older)
}

/// The key of the text that the send of `ticket` stored in these tests.
fn unsent(ticket: SendTicket) -> RowKey {
    row(700 + ticket.value())
}

/// Applies the submit `event`, and then the answer that its text is stored, which
/// must both be taken; gives the send that the submit asked for.
#[track_caller]
fn enter(shell: &mut Shell, event: ShellEvent) -> ShellEffect {
    let effect = moved(shell, event);
    let ShellEffect::Send { to, ticket, .. } = effect else {
        panic!("no send: {effect:?}");
    };
    let answer = Ok(unsent(ticket));
    moved(shell, port(PortAnswer::TextStored { to, ticket, answer }));
    effect
}

/// Applies `event`, which must be refused, checks that nothing changed, and
/// gives the refusal.
#[track_caller]
fn refused(shell: &mut Shell, event: ShellEvent) -> Refusal {
    let before = shell.clone();
    let Outcome::Refused(refusal) = shell.apply(event) else {
        panic!("taken: {shell:?}");
    };
    assert_eq!(shell, &before);
    refusal
}

/// Answers every read of a setting and of the messages of a request that runs
/// or is due: strangers are not refused, and each request holds one message.
#[track_caller]
fn read_due(shell: &mut Shell) {
    loop {
        let texts = shell.requests_pane().and_then(|pane| pane.reading);
        let answer = if let Some(op) = shell.strangers.running {
            PortAnswer::StrangersRead {
                op,
                answer: Ok(false),
            }
        } else if let Some((op, _)) = texts {
            PortAnswer::RequestTextsLoaded {
                op,
                answer: Ok(request_texts(&[(1000, "Hi")])),
            }
        } else {
            return;
        };
        moved(shell, port(answer));
    }
}
