// SPDX-License-Identifier: AGPL-3.0-only
//! The composer: what a send asks of the port, the refusals that ask for
//! nothing, and the rows of the sends that wait.

use super::conversation::{chatting, conversation, listed};
use super::{enter, moved, op, refused};
use crate::model::shell::{
    Check, Composer, ComposerPhase, Details, Excess, Gate, Main, Number, Outgoing, PortAnswer,
    Refusal, SendTicket, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    ContactPage, HistoryFault, MAX_MESSAGE_BYTES, MessageText, SendFault, SendOutcome, Trust,
};
use crate::port::doubles::chat::{by_username, contact, key, sent_at, slice};

/// `text` as a message.
pub(super) fn text(text: &str) -> MessageText {
    MessageText::new(text.to_owned())
}

/// The submit of `typed`.
pub(super) fn submit(typed: &str) -> ShellEvent {
    ShellEvent::User(UserEvent::SendSubmitted {
        to: key(1),
        text: text(typed),
    })
}

/// The ticket of the newest send that runs for `byte` in `shell`; a ticket
/// nobody waits for when none runs.
pub(super) fn ticket(shell: &Shell, byte: u8) -> SendTicket {
    shell
        .pending
        .get(&key(byte))
        .and_then(|rows| rows.iter().rev().find(|row| row.failed.is_none()))
        .map_or(SendTicket::new(u64::MAX), |row| row.ticket)
}

/// The pending rows of Ada: each text with why it failed.
fn pending(shell: &Shell) -> Vec<(String, Option<SendFault>)> {
    shell
        .pending_of(key(1))
        .iter()
        .map(|row| (row.text.as_text().to_owned(), row.failed))
        .collect()
}

/// The answer of a send to `byte`, with the ticket of the send that runs for `byte` in `shell`.
pub(super) fn answer(
    shell: &Shell,
    byte: u8,
    answer: Result<SendOutcome, SendFault>,
) -> ShellEvent {
    answer_with(byte, ticket(shell, byte), answer)
}

/// The answer of a send to `byte` with `ticket`.
fn answer_with(byte: u8, ticket: SendTicket, answer: Result<SendOutcome, SendFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Sent {
        to: key(byte),
        ticket,
        answer,
    })
}

/// Applies the answer of a send to `byte` with the ticket of the
/// send that runs for `byte`, which must be taken.
#[track_caller]
pub(super) fn answered(
    shell: &mut Shell,
    byte: u8,
    result: Result<SendOutcome, SendFault>,
) -> ShellEffect {
    let event = answer(shell, byte, result);
    moved(shell, event)
}

/// The composer of Ada in `shell`.
pub(super) fn composer(shell: &Shell) -> Composer {
    shell.composer(key(1))
}

/// The chat with Ada, empty.
pub(super) fn with_ada() -> Shell {
    chatting(listed(), 1, slice(vec![]))
}

/// `shell` with the row of Ada changed by `change`.
pub(super) fn ada_row(
    mut shell: Shell,
    change: impl FnOnce(&mut crate::port::chat::ContactLine),
) -> Shell {
    if let Some(row) = shell
        .contacts
        .rows
        .iter_mut()
        .find(|row| row.account == key(1))
    {
        change(row);
    }
    shell
}

/// The submit of `typed` from the composer drawn for the contact `byte`.
fn submit_for(byte: u8, typed: &str) -> ShellEvent {
    ShellEvent::User(UserEvent::SendSubmitted {
        to: key(byte),
        text: text(typed),
    })
}

#[test]
fn a_composer_holds_a_phase_a_generation_and_no_typed_text_but_a_refill() {
    // Naming every field: a field for typed text would not compile here
    // until it is named. The one text a composer may hold is the one its form
    // starts with, and a new composer has none.
    let Composer {
        phase,
        form,
        refill,
        unsent,
    } = Composer::default();
    assert_eq!((phase, form, refill), (ComposerPhase::Ready, 0, None));
    assert_eq!(unsent, None);
}

#[test]
fn a_conversation_opens_with_an_empty_composer_after_a_visit_to_another() {
    let mut shell = with_ada();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(shell.composer(key(1)), Composer::default());
    assert_eq!(shell.composer(key(2)), Composer::default());
    assert!(shell.composers.is_empty());
}

/// The phase of the composer that refused `over`, a text that is too long.
fn phase_of(over: &str) -> ComposerPhase {
    ComposerPhase::TooLong(Excess::of(&text(over)).expect("a text that is too long"))
}

#[test]
fn a_text_that_is_too_long_says_how_many_characters_do_not_fit() {
    let a = |count| "a".repeat(count);
    let max = MAX_MESSAGE_BYTES;
    for (typed, over) in [
        // The controls: a text that fills the bound, in characters of one byte and
        // of four.
        (a(max), None),
        ("😀".repeat(max / 4), None),
        (a(max + 1), Some(1)),
        (a(max + 250), Some(250)),
        // A character of four bytes across the bound does not fit, whole.
        (a(max - 1) + "😀", Some(1)),
        (a(max - 3) + "😀", Some(1)),
        (a(max - 3) + "😀b", Some(2)),
        ("é".repeat(max / 2 + 3), Some(3)),
    ] {
        let excess = Excess::of(&text(&typed));
        assert_eq!(excess.map(Excess::characters), over, "{}", typed.len());
        let mut shell = with_ada();
        let form = composer(&shell).form;
        let effect = moved(&mut shell, submit(&typed));
        let sends = matches!(effect, ShellEffect::Send { .. });
        assert_eq!(sends, over.is_none(), "{}", typed.len());
        // The form is the same one, so the typed text stays in it.
        assert_eq!(composer(&shell).form, form);
        if let Some(excess) = excess {
            assert_eq!(effect, ShellEffect::None);
            assert_eq!(composer(&shell).phase, ComposerPhase::TooLong(excess));
            // The number says something of a text that was not sent: no log has it.
            assert_eq!(format!("{excess:?}"), "Excess(..)");
        }
    }
}

#[test]
fn a_refused_long_text_leaves_no_text_in_the_composer() {
    let mut shell = with_ada();
    let planted = "x".repeat(MAX_MESSAGE_BYTES + 1);
    moved(&mut shell, submit_for(1, &planted));
    assert_eq!(
        shell.composer(key(1)),
        Composer {
            phase: phase_of(&planted),
            form: 0,
            refill: None,
            unsent: None,
        }
    );
    assert!(shell.pending.is_empty());
}

#[test]
fn a_submit_drawn_for_another_contact_is_refused_and_sends_nothing() {
    // The page drew the form for Bruno; by the time the submit arrives the
    // conversation with Ada is the open one.
    let mut shell = with_ada();
    let refusal = refused(&mut shell, submit_for(2, "for Bruno"));
    assert_eq!(refusal, Refusal::Unexpected);
    assert!(shell.pending.is_empty());
    assert!(shell.composers.is_empty());
}

#[test]
fn a_submit_with_no_conversation_open_is_refused_and_sends_nothing() {
    let mut shell = with_ada();
    shell.main = Main::Home;
    assert_eq!(
        refused(&mut shell, submit_for(1, "late")),
        Refusal::Unexpected
    );
    shell.main = Main::Contact(Details::of(key(1)));
    assert_eq!(
        refused(&mut shell, submit_for(1, "late")),
        Refusal::Unexpected
    );
}

#[test]
fn a_submit_drawn_for_the_open_conversation_is_sent_to_that_contact() {
    // The positive twin of the refusals above.
    let mut shell = with_ada();
    let effect = enter(&mut shell, submit_for(1, "for Ada"));
    let ShellEffect::Send {
        to,
        what: Outgoing::Typed { text, .. },
        ..
    } = effect
    else {
        panic!("a send was expected: {effect:?}");
    };
    assert_eq!((to, text.as_text()), (key(1), "for Ada"));
}

#[test]
fn a_valid_send_asks_for_one_send_and_draws_a_new_form() {
    let mut shell = with_ada();
    let effect = enter(&mut shell, submit("hola"));
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            what: Outgoing::Typed {
                text: text("hola"),
                replaces: None,
            },
            ticket: SendTicket::new(0),
        }
    );
    // The message shows at once; the composer takes the next one.
    assert_eq!(pending(&shell), [("hola".to_owned(), None)]);
    let composer = &composer(&shell);
    assert_eq!(composer.phase, ComposerPhase::Ready);
    assert_eq!(composer.form, 1);
}

#[test]
fn a_paused_contact_send_asks_for_no_effect() {
    let mut shell = ada_row(with_ada(), |row| row.trust = Trust::KeysChangedVerified);
    let row = shell
        .row(key(1))
        .cloned()
        .unwrap_or_else(|| contact(1, "Ada"));
    assert_eq!(conversation(&shell).gate(&row), Gate::Paused);
    assert_eq!(refused(&mut shell, submit("hola")), Refusal::Paused);
}

#[test]
fn a_damaged_history_send_asks_for_no_effect() {
    let mut shell = with_ada();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Err(HistoryFault::Damaged),
        }),
    );
    let row = contact(1, "Ada");
    assert_eq!(conversation(&shell).gate(&row), Gate::Off);
    assert_eq!(refused(&mut shell, submit("hola")), Refusal::Off);
}

#[test]
fn a_contact_added_by_username_takes_a_message_like_any_contact() {
    let mut shell = listed();
    shell.contacts.rows[0] = by_username(1, "Ada");
    let mut shell = chatting(shell, 1, slice(vec![]));
    assert_eq!(
        conversation(&shell).gate(&by_username(1, "Ada")),
        Gate::Open
    );
    let effect = enter(&mut shell, submit("hola"));
    assert!(
        matches!(effect, ShellEffect::Send { to, .. } if to == key(1)),
        "{effect:?}"
    );
    assert_eq!(shell.pending_of(key(1)).len(), 1);
}

#[test]
fn a_paused_contact_wins_over_every_other_gate() {
    let mut row = by_username(1, "Ada");
    row.trust = Trust::KeysChangedVerified;
    let mut shell = with_ada();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Err(HistoryFault::Damaged),
        }),
    );
    assert_eq!(conversation(&shell).gate(&row), Gate::Paused);
}

#[test]
fn keys_changed_on_a_contact_not_verified_leaves_the_composer_on() {
    let shell = ada_row(with_ada(), |row| row.trust = Trust::KeysChangedNotVerified);
    let row = shell
        .row(key(1))
        .cloned()
        .unwrap_or_else(|| contact(1, "Ada"));
    assert_eq!(conversation(&shell).gate(&row), Gate::Open);
}

#[test]
fn a_text_of_spaces_only_is_refused() {
    let mut shell = with_ada();
    assert_eq!(refused(&mut shell, submit("   ")), Refusal::Empty);
}

#[test]
fn a_second_send_queues_behind_the_first_with_its_own_ticket() {
    let mut shell = with_ada();
    enter(&mut shell, submit("uno"));
    let effect = enter(&mut shell, submit("dos"));
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            what: Outgoing::Typed {
                text: text("dos"),
                replaces: None,
            },
            ticket: SendTicket::new(1),
        }
    );
    assert_eq!(composer(&shell).form, 2);
    assert_eq!(
        pending(&shell),
        [("uno".to_owned(), None), ("dos".to_owned(), None)]
    );
}

#[test]
fn too_long_counts_bytes_not_characters() {
    // A four-byte character at the bound: as many characters as fit the
    // bound in a single-byte script, but four times the bytes.
    let at_bound = "a".repeat(MAX_MESSAGE_BYTES - 4) + "😀";
    assert_eq!(at_bound.len(), MAX_MESSAGE_BYTES);
    let mut shell = with_ada();
    assert!(matches!(
        enter(&mut shell, submit(&at_bound)),
        ShellEffect::Send { .. }
    ));

    let over = "a".repeat(MAX_MESSAGE_BYTES - 3) + "😀";
    assert!(over.chars().count() < MAX_MESSAGE_BYTES);
    let mut shell = with_ada();
    let effect = moved(&mut shell, submit(&over));
    assert_eq!(effect, ShellEffect::None);
    let composer = &composer(&shell);
    assert_eq!(composer.phase, phase_of(&over));
    // The form is not drawn anew: the typed text stays in it.
    assert_eq!(composer.form, 0);
}

#[test]
fn a_refused_send_keeps_the_typed_text() {
    let mut shell = with_ada();
    enter(&mut shell, submit("hola"));
    let effect = answered(&mut shell, 1, Err(SendFault::Unreachable));
    assert_eq!(effect, ShellEffect::None);
    // The text stays on its row, with why; the form, which may hold the
    // next message by now, is not drawn anew.
    assert_eq!(
        pending(&shell),
        [("hola".to_owned(), Some(SendFault::Unreachable))]
    );
    let composer = &composer(&shell);
    assert_eq!(composer.phase, ComposerPhase::Ready);
    assert_eq!(composer.form, 1);
}

#[test]
fn compare_number_in_a_paused_chat_opens_the_comparison_in_the_details() {
    // The operation before it read the own devices for the conversation.
    let mut shell = ada_row(with_ada(), |row| row.trust = Trust::KeysChangedVerified);
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ComparePressed));
    assert_eq!(
        effect,
        ShellEffect::LoadNumber {
            op: op(1),
            account: key(1)
        }
    );
    assert_eq!(
        shell.main,
        Main::Contact(Details {
            account: key(1),
            number: Number::Loading(op(1)),
            check: Check::Typing,
            ..Details::of(key(1))
        })
    );
}

#[test]
fn a_new_list_keeps_the_open_chat_and_says_how_its_contact_was_added() {
    let mut shell = with_ada();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![by_username(1, "Ada")],
            unreadable: 0,
            more: None,
        }))),
    );
    assert_eq!(conversation(&shell).with, key(1));
    assert_eq!(shell.facts(key(1)), by_username(1, "Ada").facts);
    assert!(matches!(
        enter(&mut shell, submit("hola")),
        ShellEffect::Send { .. }
    ));
}

#[test]
fn a_send_that_runs_keeps_its_pending_row_across_a_switch_and_back() {
    let mut shell = with_ada();
    enter(&mut shell, submit("uno"));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(pending(&shell), [("uno".to_owned(), None)]);
    assert!(matches!(
        enter(&mut shell, submit("dos")),
        ShellEffect::Send { .. }
    ));
    assert_eq!(
        pending(&shell),
        [("uno".to_owned(), None), ("dos".to_owned(), None)]
    );
}

#[test]
fn a_send_refused_after_a_trip_through_the_details_keeps_its_text_and_says_why() {
    let mut shell = with_ada();
    enter(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::DetailsPressed));
    moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    let effect = answered(&mut shell, 1, Err(SendFault::Unreachable));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        pending(&shell),
        [("hola".to_owned(), Some(SendFault::Unreachable))]
    );
}

#[test]
fn a_send_refused_while_another_chat_is_open_waits_in_its_own_composer() {
    let mut shell = with_ada();
    enter(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    answered(&mut shell, 1, Err(SendFault::NotSent));
    // The chat of Bruno is untouched; Ada's row holds the text and why.
    assert_eq!(shell.composer(key(2)), Composer::new());
    assert_eq!(shell.pending_of(key(2)).len(), 0);
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(
        pending(&shell),
        [("hola".to_owned(), Some(SendFault::NotSent))]
    );
}

#[test]
fn an_answer_with_another_ticket_never_touches_the_send_that_runs() {
    let mut shell = with_ada();
    enter(&mut shell, submit("uno"));
    let first = ticket(&shell, 1);
    answered(&mut shell, 1, Ok(sent_at(0, "uno")));
    enter(&mut shell, submit("dos"));
    let second = ticket(&shell, 1);
    assert_ne!(first, second);
    // A late refusal with the first ticket is nobody's.
    assert_eq!(
        refused(&mut shell, answer_with(1, first, Err(SendFault::NotSent))),
        Refusal::Unexpected
    );
    // A late success with the first ticket keeps its row but leaves the
    // pending row of the second send as it is.
    let mut late = sent_at(5, "uno");
    late.slice = slice(vec![]);
    moved(&mut shell, answer_with(1, first, Ok(late)));
    assert_eq!(ticket(&shell, 1), second);
    assert_eq!(pending(&shell), [("dos".to_owned(), None)]);
    assert_eq!(composer(&shell).phase, ComposerPhase::Ready);
}
