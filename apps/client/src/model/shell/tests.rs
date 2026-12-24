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
mod password;
mod pending;
mod profile;
mod qr;
mod removal;
mod request_texts;
mod requests;
mod saved_nodes;
mod second_send;
mod security;
mod shown;
mod spoken;
mod stored;
mod strangers;
mod texts;
mod time;
mod unreadable_chats;
mod unsaved;
mod unsent;
mod username;
mod verify;

use super::{
    Op, Outcome, PortAnswer, Refusal, SendTicket, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{ContactPage, RowKey, StartReport};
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
