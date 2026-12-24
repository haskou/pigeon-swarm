// SPDX-License-Identifier: AGPL-3.0-only
//! The own message on Enter: it shows at once as pending, the answer of its
//! send turns it into its stored message with no copy left behind, a refusal
//! turns it into a failed row that keeps its text, and quick sends keep
//! their order.

use super::conversation::{chatting, conversation, listed};
use super::{moved, refused};
use crate::model::shell::{
    ComposerPhase, Main, MessageKey, Origin, Pending, PortAnswer, Refusal, SendTicket, Shell,
    ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{Delivery, Direction, Line, MessageText, SendFault, SendOutcome, Trust};
use crate::port::doubles::chat::{at, key, line, own_line, row, sent_at, slice, told};
use crate::text::cut::LINES_PER_PIECE;

/// `text` as a message.
fn text(text: &str) -> MessageText {
    MessageText::new(text.to_owned())
}

/// The submit of `typed`.
fn submit(typed: &str) -> ShellEvent {
    ShellEvent::User(UserEvent::SendSubmitted {
        to: key(1),
        text: text(typed),
    })
}

/// The answer of the send of `typed` to Ada with `ticket`.
fn answer(typed: &str, ticket: SendTicket, answer: Result<SendOutcome, SendFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Sent {
        to: key(1),
        text: text(typed),
        origin: Origin::Typed,
        ticket,
        answer,
    })
}

/// The ticket of the send of `effect`.
#[track_caller]
fn ticket_of(effect: &ShellEffect) -> SendTicket {
    let ShellEffect::Send { ticket, .. } = effect else {
        panic!("no send: {effect:?}");
    };
    *ticket
}

/// The chat with Ada, with one received row at place 0.
fn with_ada() -> Shell {
    chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hola Sam", 0)]),
    )
}

/// The texts of the pending rows of Ada, oldest first, each with why it
/// failed.
fn shown(shell: &Shell) -> Vec<(String, Option<SendFault>)> {
    shell
        .pending_of(key(1))
        .iter()
        .map(|pending| (pending.text.as_text().to_owned(), pending.failed))
        .collect()
}

/// The texts of the stored messages of the chat that are drawn, oldest first.
fn drawn(shell: &Shell) -> Vec<String> {
    shell
        .drawn(conversation(shell))
        .iter()
        .map(|drawn| drawn.line.text.as_text().to_owned())
        .collect()
}

/// The answer of the newest page of Ada with `lines`.
fn page(lines: Vec<Line>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(lines)),
    })
}

#[test]
fn enter_shows_the_own_message_at_once_as_pending_and_frees_the_composer() {
    let mut shell = with_ada();
    let effect = moved(&mut shell, submit("hola"));
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            text: text("hola"),
            origin: Origin::Typed,
            ticket: SendTicket::new(0),
        }
    );
    assert_eq!(shown(&shell), [("hola".to_owned(), None)]);
    assert_eq!(
        shell.pending.get(&key(1)).map(Vec::as_slice),
        Some(
            &[Pending {
                ticket: SendTicket::new(0),
                origin: Origin::Typed,
                text: text("hola"),
                after: Some(at(0)),
                known: true,
                source: None,
                failed: None,
            }][..]
        )
    );
    // The form is drawn anew and takes the next message while the send runs.
    let composer = shell.composer(key(1));
    assert_eq!(composer.phase, ComposerPhase::Ready);
    assert_eq!(composer.form, 1);
}

#[test]
fn the_answer_turns_the_pending_row_into_its_stored_row_with_no_copy() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    let mut outcome = sent_at(1, "hola");
    outcome.slice = slice(vec![
        line(0, Direction::Received, "hola Sam", 0),
        line(1, Direction::Sent, "hola", 0),
    ]);
    moved(&mut shell, answer("hola", ticket, Ok(outcome)));
    assert_eq!(shown(&shell), []);
    assert!(shell.pending.is_empty());
    assert_eq!(drawn(&shell), ["hola Sam", "hola"]);
}

#[test]
fn a_stored_row_is_not_drawn_beside_its_running_send() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    // A message of Ada came meanwhile: its page holds the stored message, and
    // the answer of the send has not come yet.
    let lines = vec![
        line(0, Direction::Received, "hola Sam", 0),
        own_line(1, "hola", told(1, Delivery::Sent)),
        line(2, Direction::Received, "¿qué tal?", 0),
    ];
    moved(&mut shell, page(lines.clone()));
    assert_eq!(shown(&shell), [("hola".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["hola Sam", "¿qué tal?"]);
    // The answer turns the row into the message, still once.
    let mut outcome = sent_at(1, "hola");
    outcome.slice = slice(lines);
    moved(&mut shell, answer("hola", ticket, Ok(outcome)));
    assert_eq!(shown(&shell), []);
    assert_eq!(drawn(&shell), ["hola Sam", "hola", "¿qué tal?"]);
}

#[test]
fn an_older_own_message_of_the_same_text_stays_beside_a_running_send() {
    let older = line(0, Direction::Sent, "hola", 0);
    let mut shell = chatting(listed(), 1, slice(vec![older.clone()]));
    moved(&mut shell, submit("hola"));
    moved(&mut shell, page(vec![older]));
    assert_eq!(shown(&shell), [("hola".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["hola"]);
}

#[test]
fn a_message_sent_before_the_first_page_hides_no_message_of_that_page() {
    // The chat opens and the person sends before its first page came.
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    moved(&mut shell, submit("ok"));
    // The page holds an "ok" of an earlier run: not the row of this send.
    moved(&mut shell, page(vec![line(0, Direction::Sent, "ok", 0)]));
    assert_eq!(shown(&shell), [("ok".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["ok"]);
}

/// The own message at `place` that a page brings while its send runs, already
/// not delivered.
fn being_sent(place: u64, text: &str) -> Line {
    Line {
        sending: true,
        ..own_line(place, text, told(2, Delivery::NotDelivered(None)))
    }
}

#[test]
fn a_send_before_the_first_page_shows_its_message_once_and_offers_no_second_send() {
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let ticket = ticket_of(&moved(&mut shell, submit("ok")));
    // The page holds an older "ok" that failed, and the message of the send.
    let older = own_line(0, "ok", told(1, Delivery::NotDelivered(None)));
    moved(&mut shell, page(vec![older.clone(), being_sent(1, "ok")]));
    assert_eq!(shown(&shell), [("ok".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["ok"]);
    let places = |shell: &Shell| -> Vec<(u64, bool)> {
        shell
            .drawn(conversation(shell))
            .iter()
            .map(|drawn| (drawn.line.at.value(), !drawn.retrying))
            .collect()
    };
    assert_eq!(places(&shell), [(0, false)]);
    for place in [0, 1] {
        let press = ShellEvent::User(UserEvent::RetryPressed(row(place)));
        assert_eq!(refused(&mut shell, press), Refusal::Busy);
    }
    // The answer says which message it is, and that the send failed: both
    // offer their own.
    let failed = own_line(1, "ok", told(3, Delivery::NotDelivered(None)));
    let mut outcome = sent_at(1, "ok");
    outcome.slice = slice(vec![older, failed]);
    moved(&mut shell, answer("ok", ticket, Ok(outcome)));
    assert_eq!(shown(&shell), []);
    assert_eq!(places(&shell), [(0, true), (1, true)]);
}

#[test]
fn a_send_that_ends_with_a_refusal_hides_no_message_after_it() {
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let first = ticket_of(&moved(&mut shell, submit("uno")));
    moved(&mut shell, submit("dos"));
    moved(&mut shell, page(vec![being_sent(0, "uno")]));
    assert_eq!(drawn(&shell), Vec::<String>::new());
    // Nobody knows whether it went out. Its message is there, and "dos" runs.
    moved(&mut shell, answer("uno", first, Err(SendFault::NotSaved)));
    assert_eq!(drawn(&shell), ["uno"]);
}

#[test]
fn a_stored_send_whose_page_was_not_read_leaves_its_message_drawn_beside_the_next_send() {
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let first = ticket_of(&moved(&mut shell, submit("uno")));
    moved(&mut shell, submit("dos"));
    moved(&mut shell, page(vec![being_sent(0, "uno")]));
    assert_eq!(drawn(&shell), Vec::<String>::new());
    // "uno" is stored, but the page after it could not be read.
    let mut outcome = sent_at(0, "uno");
    outcome.slice = slice(Vec::new());
    moved(&mut shell, answer("uno", first, Ok(outcome)));
    assert_eq!(shown(&shell), [("dos".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["uno"]);
}

#[test]
fn a_send_refused_on_a_removed_device_is_not_offered_again() {
    for (fault, offered) in [
        (SendFault::DeviceRemoved, false),
        // The control: a refusal that a new try can end.
        (SendFault::NotSent, true),
    ] {
        let mut shell = with_ada();
        let ticket = ticket_of(&moved(&mut shell, submit("hola")));
        moved(&mut shell, answer("hola", ticket, Err(fault)));
        // Nothing went out, so a lock says that a text is lost and no more.
        assert!(shell.holds_a_draft() && !shell.waits_for_a_send());
        let press = ShellEvent::User(UserEvent::RetryPendingPressed(ticket));
        if offered {
            moved(&mut shell, press);
        } else {
            assert_eq!(refused(&mut shell, press), Refusal::Unexpected);
        }
    }
}

#[test]
fn the_first_message_of_an_empty_chat_is_drawn_once() {
    let mut shell = chatting(listed(), 1, slice(Vec::new()));
    moved(&mut shell, submit("ok"));
    moved(&mut shell, page(vec![line(0, Direction::Sent, "ok", 0)]));
    assert_eq!(shown(&shell), [("ok".to_owned(), None)]);
    assert_eq!(drawn(&shell), Vec::<String>::new());
}

#[test]
fn a_send_whose_page_was_not_read_hides_no_message_from_the_next_one() {
    let mut shell = with_ada();
    let first = ticket_of(&moved(&mut shell, submit("uno")));
    moved(&mut shell, submit("dos"));
    // "uno" is stored at a place the answer cannot say.
    let mut outcome = sent_at(1, "uno");
    outcome.slice = slice(Vec::new());
    moved(&mut shell, answer("uno", first, Ok(outcome)));
    // The page read again shows it, though "dos" was sent before that page.
    moved(
        &mut shell,
        page(vec![
            line(0, Direction::Received, "hola Sam", 0),
            line(1, Direction::Sent, "uno", 0),
        ]),
    );
    assert_eq!(shown(&shell), [("dos".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["hola Sam", "uno"]);
}

#[test]
fn a_refused_send_turns_the_pending_row_into_a_failed_row_that_keeps_its_text() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    // The person types the next message meanwhile: its form stays.
    let form = shell.composer(key(1)).form;
    let effect = moved(
        &mut shell,
        answer("hola", ticket, Err(SendFault::Unreachable)),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shown(&shell),
        [("hola".to_owned(), Some(SendFault::Unreachable))]
    );
    let composer = shell.composer(key(1));
    assert_eq!(composer.form, form);
    // It is not dropped by a page read again.
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(vec![line(0, Direction::Received, "hola Sam", 0)])),
        }),
    );
    assert_eq!(
        shown(&shell),
        [("hola".to_owned(), Some(SendFault::Unreachable))]
    );
}

#[test]
fn a_failed_row_can_be_sent_again_and_goes_last() {
    let mut shell = with_ada();
    let first = ticket_of(&moved(&mut shell, submit("uno")));
    moved(&mut shell, answer("uno", first, Err(SendFault::NotSent)));
    moved(&mut shell, submit("dos"));
    let effect = moved(
        &mut shell,
        ShellEvent::User(UserEvent::RetryPendingPressed(first)),
    );
    let again = ticket_of(&effect);
    assert_ne!(again, first);
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            text: text("uno"),
            origin: Origin::Retry,
            ticket: again,
        }
    );
    assert_eq!(
        shown(&shell),
        [("dos".to_owned(), None), ("uno".to_owned(), None)]
    );
    // A row that runs, and a ticket of no row, cannot be sent again.
    assert_eq!(
        refused(
            &mut shell,
            ShellEvent::User(UserEvent::RetryPendingPressed(again))
        ),
        Refusal::Unexpected
    );
    assert_eq!(
        refused(
            &mut shell,
            ShellEvent::User(UserEvent::RetryPendingPressed(SendTicket::new(99)))
        ),
        Refusal::Unexpected
    );
}

#[test]
fn a_failed_row_that_may_have_gone_out_is_not_offered_again() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(&mut shell, answer("hola", ticket, Err(SendFault::NotSaved)));
    assert_eq!(
        refused(
            &mut shell,
            ShellEvent::User(UserEvent::RetryPendingPressed(ticket))
        ),
        Refusal::Unexpected
    );
    // The row keeps its text and says why.
    assert_eq!(
        shown(&shell),
        [("hola".to_owned(), Some(SendFault::NotSaved))]
    );
}

#[test]
fn a_failed_row_of_a_full_history_can_be_sent_again_when_its_text_cannot_go_back() {
    // Another send of the chat still runs, so the box is not given back to
    // the refused text: its row stays, with its own "Try again".
    for fault in [SendFault::ConversationFull, SendFault::HistoryFull] {
        let mut shell = with_ada();
        let ticket = ticket_of(&moved(&mut shell, submit("hola")));
        moved(&mut shell, submit("and then"));
        moved(&mut shell, answer("hola", ticket, Err(fault)));
        assert_eq!(shown(&shell)[0], ("hola".to_owned(), Some(fault)));
        let effect = moved(
            &mut shell,
            ShellEvent::User(UserEvent::RetryPendingPressed(ticket)),
        );
        assert!(matches!(effect, ShellEffect::Send { .. }), "{fault:?}");
    }
}

#[test]
fn a_failed_row_of_a_paused_contact_is_not_sent_again() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(&mut shell, answer("hola", ticket, Err(SendFault::Paused)));
    if let Some(row) = shell
        .contacts
        .rows
        .iter_mut()
        .find(|row| row.account == key(1))
    {
        row.trust = Trust::KeysChangedVerified;
    }
    assert_eq!(
        refused(
            &mut shell,
            ShellEvent::User(UserEvent::RetryPendingPressed(ticket))
        ),
        Refusal::Paused
    );
    assert_eq!(
        shown(&shell),
        [("hola".to_owned(), Some(SendFault::Paused))]
    );
}

/// `shell` with the trust `trust` in the contact 1.
fn trusted(mut shell: Shell, trust: Trust) -> Shell {
    for row in &mut shell.contacts.rows {
        if row.account == key(1) {
            row.trust = trust;
        }
    }
    shell
}

#[test]
fn a_first_send_refused_for_changed_keys_leads_to_the_comparison_and_then_goes_on() {
    let mut shell = trusted(with_ada(), Trust::KeysChangedNotVerified);
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    // The contact is not verified and nothing was refused yet: a warning.
    assert!(!shell.refused_for_keys(&shell.contacts.rows[0]));
    moved(&mut shell, answer("hola", ticket, Err(SendFault::Paused)));
    let mut shell = trusted(shell, Trust::KeysChangedNotVerified);
    let retry = || ShellEvent::User(UserEvent::RetryPendingPressed(ticket));
    assert_eq!(refused(&mut shell, submit("otra")), Refusal::Paused);
    assert_eq!(refused(&mut shell, retry()), Refusal::Paused);
    let mut compared = shell.clone();
    moved(&mut compared, ShellEvent::User(UserEvent::ComparePressed));
    assert!(matches!(compared.main, Main::Contact(_)));
    // The number was compared: the same message goes out.
    let mut shell = trusted(shell, Trust::Verified);
    let effect = moved(&mut shell, retry());
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
}

#[test]
fn a_send_refused_for_another_reason_pauses_no_contact_with_changed_keys() {
    let mut shell = trusted(with_ada(), Trust::KeysChangedNotVerified);
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(
        &mut shell,
        answer("hola", ticket, Err(SendFault::Unreachable)),
    );
    let mut shell = trusted(shell, Trust::KeysChangedNotVerified);
    let effect = moved(&mut shell, submit("otra"));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
}

#[test]
fn two_quick_sends_keep_their_order_while_they_run_and_once_stored() {
    let mut shell = with_ada();
    let first = ticket_of(&moved(&mut shell, submit("uno")));
    let second = ticket_of(&moved(&mut shell, submit("dos")));
    assert_ne!(first, second);
    assert_eq!(
        shown(&shell),
        [("uno".to_owned(), None), ("dos".to_owned(), None)]
    );
    // The first is stored: its row is drawn from the history, the second
    // still pending after it.
    let mut one = sent_at(1, "uno");
    one.slice = slice(vec![
        line(0, Direction::Received, "hola Sam", 0),
        line(1, Direction::Sent, "uno", 0),
    ]);
    moved(&mut shell, answer("uno", first, Ok(one)));
    assert_eq!(shown(&shell), [("dos".to_owned(), None)]);
    let mut two = sent_at(2, "dos");
    two.slice = slice(vec![
        line(0, Direction::Received, "hola Sam", 0),
        line(1, Direction::Sent, "uno", 0),
        line(2, Direction::Sent, "dos", 0),
    ]);
    moved(&mut shell, answer("dos", second, Ok(two)));
    assert_eq!(shown(&shell), []);
    let texts: Vec<&str> = conversation(&shell)
        .lines
        .values()
        .map(|line| line.text.as_text())
        .collect();
    assert_eq!(texts, ["hola Sam", "uno", "dos"]);
}

#[test]
fn two_quick_sends_of_one_text_each_take_their_own_row() {
    let mut shell = with_ada();
    moved(&mut shell, submit("sí"));
    moved(&mut shell, submit("sí"));
    // The first is stored and answered; a page then brings the second, whose
    // answer has not come: each text is drawn as often as it was typed.
    let first = shell.pending_of(key(1))[0].ticket;
    let lines = vec![
        line(0, Direction::Received, "hola Sam", 0),
        line(1, Direction::Sent, "sí", 0),
        line(2, Direction::Sent, "sí", 0),
    ];
    let mut one = sent_at(1, "sí");
    one.slice = slice(lines[..2].to_vec());
    moved(&mut shell, answer("sí", first, Ok(one)));
    moved(&mut shell, page(lines));
    assert_eq!(shown(&shell), [("sí".to_owned(), None)]);
    assert_eq!(drawn(&shell), ["hola Sam", "sí"]);
}

#[test]
fn a_pending_row_outlives_a_switch_of_chat_and_its_answer_still_lands() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, answer("hola", ticket, Err(SendFault::NotSent)));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(
        shown(&shell),
        [("hola".to_owned(), Some(SendFault::NotSent))]
    );
    // The composer of Bruno never saw any of it.
    assert_eq!(shell.composer(key(2)), crate::model::shell::Composer::new());
}

#[test]
fn a_refusal_for_no_pending_row_is_refused() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(&mut shell, answer("hola", ticket, Err(SendFault::NotSent)));
    // The same refusal again: the row failed already.
    assert_eq!(
        refused(&mut shell, answer("hola", ticket, Err(SendFault::NotSent))),
        Refusal::Unexpected
    );
    assert_eq!(
        refused(
            &mut shell,
            answer("x", SendTicket::new(42), Err(SendFault::NotSent))
        ),
        Refusal::Unexpected
    );
}

#[test]
fn a_stored_answer_after_a_switch_of_chat_drops_its_pending_row() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, answer("hola", ticket, Ok(sent_at(1, "hola"))));
    assert!(shell.pending.is_empty());
}

#[test]
fn a_message_shown_whole_while_it_was_sent_stays_whole_once_stored_and_says_nothing_new() {
    let tall = vec!["a line"; LINES_PER_PIECE + 1].join("\n");
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit(&tall)));
    let press = UserEvent::MorePressed(MessageKey::Pending(ticket));
    moved(&mut shell, ShellEvent::User(press));
    assert!(conversation(&shell).cuts.last().is_some());
    moved(&mut shell, answer(&tall, ticket, Ok(sent_at(1, &tall))));
    let cuts = &conversation(&shell).cuts;
    assert_eq!(cuts.pieces(MessageKey::Stored(row(1))), 2);
    assert_eq!(cuts.pieces(MessageKey::Pending(ticket)), 1);
    assert_eq!(cuts.last(), None, "it was said of the row that went");
}

#[test]
fn a_send_that_is_stored_leaves_what_was_said_of_another_message() {
    let tall = vec!["a line"; LINES_PER_PIECE + 1].join("\n");
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, &tall, 0)]),
    );
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    let long = MessageKey::Stored(row(0));
    moved(&mut shell, ShellEvent::User(UserEvent::MorePressed(long)));
    moved(&mut shell, answer("hola", ticket, Ok(sent_at(1, "hola"))));
    let last = conversation(&shell).cuts.last().expect("still said");
    assert_eq!(last.message, long);
}
