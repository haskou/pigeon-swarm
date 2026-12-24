// SPDX-License-Identifier: AGPL-3.0-only
//! A send refused for want of room: the text goes back into the box with the
//! notice of a full history, and nothing is lost. It goes there only when no
//! stored message shows it and the box is empty.

use super::conversation::{chatting, conversation, holding, listed};
use super::delivery::{FAILED, again, with_states};
use super::requests::{accepted, accepting, answered, chosen, marta, nobody, pane};
use super::{moved, refused};
use crate::model::shell::{
    Composer, ComposerPhase, Full, MessageKey, Origin, PortAnswer, Refusal, SendTicket, Shell,
    ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{AcceptFault, Direction, MessageText, SendFault, SendOutcome};
use crate::port::doubles::chat::{key, line, request_list, sent_at, slice};
use crate::text::cut::LINES_PER_PIECE;

/// `text` as a message.
fn text(text: &str) -> MessageText {
    MessageText::new(text.to_owned())
}

/// The submit of `typed` to Ada.
fn submit(typed: &str) -> ShellEvent {
    ShellEvent::User(UserEvent::SendSubmitted {
        to: key(1),
        text: text(typed),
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

/// The answer of the send of `typed` to Ada with `ticket`.
fn answer(
    typed: &str,
    origin: Origin,
    ticket: SendTicket,
    answer: Result<SendOutcome, SendFault>,
) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Sent {
        to: key(1),
        text: text(typed),
        origin,
        ticket,
        answer,
    })
}

/// The open chat with Ada.
fn with_ada() -> Shell {
    chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hola Sam", 0)]),
    )
}

/// The chat with Ada after a send of "hola" refused with `fault`.
fn refused_for_room(fault: SendFault) -> Shell {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(
        &mut shell,
        answer("hola", Origin::Typed, ticket, Err(fault)),
    );
    shell
}

#[test]
fn a_full_chat_gives_the_text_back_with_the_notice_of_a_full_chat() {
    let shell = refused_for_room(SendFault::ConversationFull);
    assert_eq!(
        shell.composer(key(1)),
        Composer {
            phase: ComposerPhase::Full(Full::Chat),
            form: 2,
            refill: Some(text("hola")),
        }
    );
    assert!(shell.pending.is_empty(), "no failed row is left behind");
}

#[test]
fn a_full_history_gives_the_text_back_with_the_notice_of_a_full_device() {
    let shell = refused_for_room(SendFault::HistoryFull);
    assert_eq!(
        shell.composer(key(1)).phase,
        ComposerPhase::Full(Full::Device)
    );
    assert_eq!(shell.composer(key(1)).refill, Some(text("hola")));
}

#[test]
fn a_text_that_goes_back_into_the_box_leaves_nothing_said_of_its_row() {
    for fault in [SendFault::HistoryFull, SendFault::ConversationFull] {
        let tall = vec!["a line"; LINES_PER_PIECE + 1].join("\n");
        let mut shell = with_ada();
        let ticket = ticket_of(&moved(&mut shell, submit(&tall)));
        let row = MessageKey::Pending(ticket);
        moved(&mut shell, ShellEvent::User(UserEvent::MorePressed(row)));
        assert!(conversation(&shell).cuts.completed(row));
        moved(&mut shell, answer(&tall, Origin::Typed, ticket, Err(fault)));
        let cuts = &conversation(&shell).cuts;
        assert_eq!(cuts.last(), None, "{fault:?}");
        assert_eq!(cuts.pieces(row), 1, "{fault:?}");
    }
}

#[test]
fn a_try_again_refused_for_room_gives_its_text_back_too() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(
        &mut shell,
        answer("hola", Origin::Typed, ticket, Err(SendFault::NotSent)),
    );
    let effect = moved(
        &mut shell,
        ShellEvent::User(UserEvent::RetryPendingPressed(ticket)),
    );
    moved(
        &mut shell,
        answer(
            "hola",
            Origin::Retry,
            ticket_of(&effect),
            Err(SendFault::ConversationFull),
        ),
    );
    assert_eq!(shell.composer(key(1)).refill, Some(text("hola")));
    assert!(shell.pending.is_empty());
}

#[test]
fn a_text_that_cannot_go_back_stays_as_a_failed_row() {
    // A second send runs, so the box belongs to the next message.
    let mut shell = with_ada();
    let first = ticket_of(&moved(&mut shell, submit("hola")));
    moved(&mut shell, submit("and you"));
    moved(
        &mut shell,
        answer(
            "hola",
            Origin::Typed,
            first,
            Err(SendFault::ConversationFull),
        ),
    );
    assert_eq!(shell.composer(key(1)).phase, ComposerPhase::Ready);
    assert_eq!(shell.composer(key(1)).refill, None);
    let rows = shell.pending_of(key(1));
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].failed, Some(SendFault::ConversationFull));
}

#[test]
fn a_refusal_does_not_overwrite_the_text_already_back_in_the_box() {
    let mut shell = with_ada();
    let one = ticket_of(&moved(&mut shell, submit("one")));
    let two = ticket_of(&moved(&mut shell, submit("two")));
    moved(
        &mut shell,
        answer("one", Origin::Typed, one, Err(SendFault::NotSent)),
    );
    moved(
        &mut shell,
        answer("two", Origin::Typed, two, Err(SendFault::ConversationFull)),
    );
    assert_eq!(shell.composer(key(1)).refill, Some(text("two")));
    // "One" is tried again and refused for room too: its box is taken, so
    // its row stays.
    let effect = moved(
        &mut shell,
        ShellEvent::User(UserEvent::RetryPendingPressed(one)),
    );
    moved(
        &mut shell,
        answer(
            "one",
            Origin::Retry,
            ticket_of(&effect),
            Err(SendFault::ConversationFull),
        ),
    );
    assert_eq!(shell.composer(key(1)).refill, Some(text("two")));
    let rows = shell.pending_of(key(1));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].text, text("one"));
    assert_eq!(rows[0].failed, Some(SendFault::ConversationFull));
}

/// The page says whether the field of the form of Ada numbered `form` is empty.
const fn field(form: u32, empty: bool) -> ShellEvent {
    ShellEvent::Field {
        with: key(1),
        form,
        empty,
    }
}

#[test]
fn a_full_history_puts_no_stored_message_in_the_field() {
    for fault in [SendFault::ConversationFull, SendFault::HistoryFull] {
        let mut shell = with_states(&[FAILED]);
        let before = shell.composer(key(1));
        // Two presses: under the stored message, then under the row that its
        // refused send left.
        let mut press = again(0);
        for _ in 0..2 {
            let ticket = ticket_of(&moved(&mut shell, press));
            moved(
                &mut shell,
                answer("text 0", Origin::Retry, ticket, Err(fault)),
            );
            assert_eq!(shell.composer(key(1)), before, "{fault:?}");
            let [row] = shell.pending_of(key(1)) else {
                panic!("{fault:?}: one row: {:?}", shell.pending);
            };
            assert_eq!(row.failed, Some(fault));
            assert_eq!(row.text, text("text 0"));
            // The stored message offers no second send beside it.
            assert_eq!(refused(&mut shell, again(0)), Refusal::Busy, "{fault:?}");
            press = ShellEvent::User(UserEvent::RetryPendingPressed(ticket));
        }
    }
}

#[test]
fn a_text_put_back_does_not_wipe_what_was_typed() {
    for fault in [SendFault::ConversationFull, SendFault::HistoryFull] {
        let mut shell = with_ada();
        let ticket = ticket_of(&moved(&mut shell, submit("hola")));
        let typing = shell.composer(key(1));
        moved(&mut shell, field(typing.form, false));
        moved(
            &mut shell,
            answer("hola", Origin::Typed, ticket, Err(fault)),
        );
        // The form is the same one, so the page keeps what is typed in it.
        assert_eq!(shell.composer(key(1)), typing, "{fault:?}");
        let [row] = shell.pending_of(key(1)) else {
            panic!("{fault:?}: one row: {:?}", shell.pending);
        };
        assert_eq!((row.failed, &row.text), (Some(fault), &text("hola")));
        // Once the field is empty again, "Try again" puts the text back.
        moved(&mut shell, field(typing.form, true));
        let effect = moved(
            &mut shell,
            ShellEvent::User(UserEvent::RetryPendingPressed(ticket)),
        );
        moved(
            &mut shell,
            answer("hola", Origin::Retry, ticket_of(&effect), Err(fault)),
        );
        assert_eq!(shell.composer(key(1)).refill, Some(text("hola")));
        assert!(shell.pending.is_empty(), "{fault:?}");
    }
}

#[test]
fn what_the_page_says_of_a_field_counts_for_that_form_only() {
    let mut shell = with_ada();
    let first = shell.composer(key(1)).form;
    moved(&mut shell, field(first, false));
    assert!(shell.field_is_filled(key(1)));
    // The submit draws a new form, which is empty until the page says more.
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    assert!(!shell.field_is_filled(key(1)));
    // A late word on the form that is gone, or on another chat, is dropped.
    assert_eq!(
        refused(&mut shell, field(first, false)),
        Refusal::Unexpected
    );
    let elsewhere = ShellEvent::Field {
        with: key(2),
        form: 0,
        empty: false,
    };
    assert_eq!(refused(&mut shell, elsewhere), Refusal::Unexpected);
    // A chat that is left takes its field with it: the text goes back.
    let now = shell.composer(key(1)).form;
    moved(&mut shell, field(now, false));
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert!(!shell.field_is_filled(key(1)));
    moved(
        &mut shell,
        answer(
            "hola",
            Origin::Typed,
            ticket,
            Err(SendFault::ConversationFull),
        ),
    );
    assert_eq!(shell.composer(key(1)).refill, Some(text("hola")));
}

#[test]
fn a_chat_opened_again_over_itself_still_knows_that_its_field_is_filled() {
    // The form of the same contact stays in the page, so the page says nothing
    // new of its field.
    let mut shell = with_ada();
    moved(&mut shell, field(0, false));
    let (same, _) = shell.opening(key(1));
    assert!(same.field_is_filled(key(1)));
    let (other, _) = shell.opening(key(2));
    assert!(!other.field_is_filled(key(2)));
}

#[test]
fn a_refusal_that_is_not_about_room_keeps_its_failed_row() {
    let mut shell = with_ada();
    let ticket = ticket_of(&moved(&mut shell, submit("hola")));
    moved(
        &mut shell,
        answer("hola", Origin::Typed, ticket, Err(SendFault::NotSent)),
    );
    assert_eq!(shell.composer(key(1)).refill, None);
    assert_eq!(shell.pending_of(key(1)).len(), 1);
}

#[test]
fn sending_again_takes_the_notice_and_the_refill_away() {
    let mut shell = refused_for_room(SendFault::ConversationFull);
    moved(&mut shell, submit("hola"));
    let composer = shell.composer(key(1));
    assert_eq!(composer.phase, ComposerPhase::Ready);
    assert_eq!(composer.refill, None);
}

#[test]
fn a_send_that_goes_through_takes_the_notice_away() {
    let mut shell = refused_for_room(SendFault::ConversationFull);
    // Room was made some other way and a send of the same chat is stored.
    let ticket = ticket_of(&moved(&mut shell, submit("again")));
    shell.composers.insert(
        key(1),
        Composer {
            phase: ComposerPhase::Full(Full::Chat),
            ..shell.composer(key(1))
        },
    );
    moved(
        &mut shell,
        answer("again", Origin::Typed, ticket, Ok(sent_at(1, "again"))),
    );
    assert_eq!(shell.composer(key(1)).phase, ComposerPhase::Ready);
}

#[test]
fn the_refill_stays_through_a_visit_to_another_page() {
    let mut shell = refused_for_room(SendFault::ConversationFull);
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert_eq!(shell.composer(key(1)).refill, Some(text("hola")));
    assert_eq!(
        shell.composer(key(1)).phase,
        ComposerPhase::Full(Full::Chat)
    );
}

#[test]
fn only_a_refusal_for_room_is_a_full_history() {
    assert_eq!(Full::of(SendFault::ConversationFull), Some(Full::Chat));
    assert_eq!(Full::of(SendFault::HistoryFull), Some(Full::Device));
    assert_eq!(Full::of(SendFault::NotSaved), None);
    assert_eq!(Full::of(SendFault::OutboxFull), None);
    assert_eq!(Full::of(SendFault::TooManyUnconfirmed), None);
}

#[test]
fn only_a_full_chat_deletes_the_open_chat_with_its_first_button() {
    assert!(Full::Chat.deletes_this_chat());
    assert!(!Full::Device.deletes_this_chat());
    assert!(!Full::Accept.deletes_this_chat());
}

#[test]
fn room_made_lifts_the_notices_and_forgets_nothing_of_any_chat() {
    let full = |shell: &Shell, byte: u8, phase: ComposerPhase| {
        let mut shell = shell.clone();
        let composer = Composer {
            phase,
            ..shell.composer(key(byte))
        };
        shell.composers.insert(key(byte), composer);
        shell
    };
    let ready = holding(holding(with_ada(), 1), 2);
    let ada_full = full(&ready, 1, ComposerPhase::Full(Full::Chat));
    let both_full = full(&ada_full, 2, ComposerPhase::Full(Full::Device));
    // For every chat, and for one chat only: the notice is all that goes.
    assert_eq!(both_full.clone().with_room_made(None), ready);
    assert_eq!(both_full.with_room_made(Some(key(2))), ada_full);
}

#[test]
fn room_made_from_the_page_of_a_request_stays_on_it() {
    let (mut shell, op) = accepting();
    moved(&mut shell, accepted(op, 11, Err(AcceptFault::HistoryFull)));
    let list = request_list(vec![marta(), nobody()]);
    answered(&mut shell, Ok(list));
    assert_eq!(pane(&shell).full_notice(), Some(Full::Accept));
    let shell = shell.with_room_made(None);
    assert_eq!(pane(&shell).full_notice(), None);
    assert_eq!(chosen(&shell).line, marta());
}
