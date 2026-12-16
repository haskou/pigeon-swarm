// SPDX-License-Identifier: AGPL-3.0-only
//! The composer and the delivery line: what a send asks of the port, the
//! refusals that ask for nothing, and the state under each own message.

use super::conversation::{chatting, conversation, listed};
use super::{moved, op, refused, reload};
use crate::model::shell::{
    Check, Composer, ComposerPhase, Details, Gate, Main, Number, Origin, PortAnswer, Refusal,
    RunSend, SendTicket, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    ChatEvent, ContactPage, Delivery, Direction, HistoryFault, MAX_MESSAGE_BYTES, MessageText,
    NotDeliveredWhy, Route, SendFault, SendOutcome, Trust,
};
use crate::port::doubles::chat::{at, contact, held_only, key, line, send_ref, sent_at, slice};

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

/// The ticket of the newest send that runs for `byte` in `shell`; a ticket
/// nobody waits for when none runs.
fn ticket(shell: &Shell, byte: u8) -> SendTicket {
    shell
        .pending
        .get(&key(byte))
        .and_then(|rows| rows.iter().rev().find(|row| row.failed.is_none()))
        .map_or(SendTicket::new(u64::MAX), |row| row.ticket)
}

/// The pending rows of Ada that show: each text with why it failed.
fn pending(shell: &Shell) -> Vec<(String, Option<SendFault>)> {
    shell
        .pending_shown(key(1))
        .into_iter()
        .map(|row| (row.text.as_text().to_owned(), row.failed))
        .collect()
}

/// The answer of a send of `typed` to `byte` started by `origin`, with the
/// ticket of the send that runs for `byte` in `shell`.
fn answer(
    shell: &Shell,
    byte: u8,
    typed: &str,
    origin: Origin,
    answer: Result<SendOutcome, SendFault>,
) -> ShellEvent {
    answer_with(byte, typed, origin, ticket(shell, byte), answer)
}

/// The answer of a send of `typed` to `byte` started by `origin` with
/// `ticket`.
fn answer_with(
    byte: u8,
    typed: &str,
    origin: Origin,
    ticket: SendTicket,
    answer: Result<SendOutcome, SendFault>,
) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Sent {
        to: key(byte),
        text: text(typed),
        origin,
        ticket,
        answer,
    })
}

/// Applies the answer of a send of `typed` to `byte` with the ticket of the
/// send that runs for `byte`, which must be taken.
#[track_caller]
fn answered(
    shell: &mut Shell,
    byte: u8,
    typed: &str,
    origin: Origin,
    result: Result<SendOutcome, SendFault>,
) -> ShellEffect {
    let event = answer(shell, byte, typed, origin, result);
    moved(shell, event)
}

/// The composer of Ada in `shell`.
fn composer(shell: &Shell) -> Composer {
    shell.composer(key(1))
}

/// The chat with Ada, empty.
fn with_ada() -> Shell {
    chatting(listed(), 1, slice(vec![]))
}

/// The chat with Ada, after the sends of `typed`, each taken at the next
/// place and answered with `delivery`.
fn after_sends(sends: &[(&str, Delivery)]) -> Shell {
    let mut shell = with_ada();
    for (number, (typed, delivery)) in sends.iter().enumerate() {
        let place = u64::try_from(number).unwrap_or(0);
        moved(&mut shell, submit(typed));
        let mut outcome = sent_at(place + 1, place, typed);
        outcome.delivery = *delivery;
        outcome.slice = slice(
            (0..=place)
                .map(|row| line(row, Direction::Sent, "x", 0))
                .collect(),
        );
        answered(&mut shell, 1, typed, Origin::Typed, Ok(outcome));
    }
    shell
}

/// `shell` with the row of Ada changed by `change`.
fn ada_row(mut shell: Shell, change: impl FnOnce(&mut crate::port::chat::ContactLine)) -> Shell {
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
    // until it is named. The one text a composer may hold is the one a send
    // refused for want of room put back, and a new composer has none.
    let Composer {
        phase,
        form,
        refill,
    } = Composer::default();
    assert_eq!((phase, form, refill), (ComposerPhase::Ready, 0, None));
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

#[test]
fn a_refused_long_text_leaves_no_text_in_the_composer() {
    let mut shell = with_ada();
    let planted = "x".repeat(MAX_MESSAGE_BYTES + 1);
    moved(&mut shell, submit_for(1, &planted));
    assert_eq!(
        shell.composer(key(1)),
        Composer {
            phase: ComposerPhase::Refused(SendFault::TooLong),
            form: 0,
            refill: None,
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
    let effect = moved(&mut shell, submit_for(1, "for Ada"));
    let ShellEffect::Send { to, text, .. } = effect else {
        panic!("a send was expected: {effect:?}");
    };
    assert_eq!((to, text.as_text()), (key(1), "for Ada"));
}

#[test]
fn a_valid_send_asks_for_one_send_and_draws_a_new_form() {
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
fn a_contact_held_without_its_card_takes_a_message_like_any_contact() {
    let mut shell = listed();
    shell.contacts.rows[0] = held_only(1, "Ada");
    let mut shell = chatting(shell, 1, slice(vec![]));
    assert_eq!(conversation(&shell).gate(&held_only(1, "Ada")), Gate::Open);
    let effect = moved(&mut shell, submit("hola"));
    assert!(
        matches!(effect, ShellEffect::Send { to, .. } if to == key(1)),
        "{effect:?}"
    );
    assert_eq!(shell.pending_shown(key(1)).len(), 1);
}

#[test]
fn a_paused_contact_wins_over_every_other_gate() {
    let mut row = held_only(1, "Ada");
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
    moved(&mut shell, submit("uno"));
    let effect = moved(&mut shell, submit("dos"));
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            text: text("dos"),
            origin: Origin::Typed,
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
        moved(&mut shell, submit(&at_bound)),
        ShellEffect::Send { .. }
    ));

    let over = "a".repeat(MAX_MESSAGE_BYTES - 3) + "😀";
    assert!(over.chars().count() < MAX_MESSAGE_BYTES);
    let mut shell = with_ada();
    let effect = moved(&mut shell, submit(&over));
    assert_eq!(effect, ShellEffect::None);
    let composer = &composer(&shell);
    assert_eq!(composer.phase, ComposerPhase::Refused(SendFault::TooLong));
    // The form is not drawn anew: the typed text stays in it.
    assert_eq!(composer.form, 0);
}

#[test]
fn a_sent_answer_keeps_the_send_at_its_place_and_shows_the_page() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    answered(
        &mut shell,
        1,
        "hola",
        Origin::Typed,
        Ok(sent_at(3, 0, "hola")),
    );
    let chat = conversation(&shell);
    assert_eq!(composer(&shell).phase, ComposerPhase::Ready);
    assert_eq!(composer(&shell).form, 1);
    assert_eq!(chat.lines.len(), 1);
    assert_eq!(
        shell.sends.get(&key(1)).and_then(|sends| sends.get(&at(0))),
        Some(&RunSend {
            send: send_ref(3),
            delivery: Delivery::Sent,
            text: text("hola"),
        })
    );
}

#[test]
fn a_refused_send_keeps_the_typed_text() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let effect = answered(
        &mut shell,
        1,
        "hola",
        Origin::Typed,
        Err(SendFault::Unreachable),
    );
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
    assert!(shell.sends.is_empty());
}

#[test]
fn a_send_refused_as_paused_reads_the_list_again() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Err(SendFault::Paused));
    assert_eq!(effect, reload(&shell));
    assert!(shell.contacts.loading);
}

#[test]
fn a_send_this_device_could_not_store_shows_as_a_line_of_this_session() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let outcome = SendOutcome {
        row: None,
        saved: false,
        slice: slice(vec![]),
        ..sent_at(4, 0, "hola")
    };
    answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    let local = &shell.local_of(key(1));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].direction, Direction::Sent);
    assert_eq!(local[0].delivery, Some((send_ref(4), Delivery::Sent)));
    // Its delivery changes with the runtime too.
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            send: send_ref(4),
            state: Delivery::NotDelivered(NotDeliveredWhy::Expired),
        }),
    );
    assert_eq!(
        shell.local_of(key(1))[0].delivery,
        Some((
            send_ref(4),
            Delivery::NotDelivered(NotDeliveredWhy::Expired)
        ))
    );
}

#[test]
fn a_send_to_keys_that_changed_warns_and_stays_on() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let outcome = SendOutcome {
        warned: true,
        ..sent_at(1, 0, "hola")
    };
    answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    assert!(conversation(&shell).warned);
    assert_eq!(composer(&shell).phase, ComposerPhase::Ready);
}

#[test]
fn retry_sends_the_text_of_that_row_and_keeps_its_state() {
    let failed = Delivery::NotDelivered(NotDeliveredWhy::Unreachable);
    let mut shell = after_sends(&[("uno", failed)]);
    let form = composer(&shell).form;
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0))));
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            text: text("uno"),
            origin: Origin::Retry,
            ticket: ticket(&shell, 1),
        }
    );
    // A retry draws no new form: what the person types meanwhile stays.
    assert_eq!(composer(&shell).form, form);
    let mut outcome = sent_at(9, 1, "uno");
    outcome.slice = slice(vec![
        line(0, Direction::Sent, "uno", 0),
        line(1, Direction::Sent, "uno", 0),
    ]);
    answered(&mut shell, 1, "uno", Origin::Retry, Ok(outcome));
    assert_eq!(shell.delivery_at(key(1), at(0)), Some(failed));
    assert_eq!(shell.delivery_at(key(1), at(1)), Some(Delivery::Sent));
    // A retry that fails hands no text back to the form.
    moved(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0))));
    answered(&mut shell, 1, "uno", Origin::Retry, Err(SendFault::NotSent));
    let composer = &composer(&shell);
    assert_eq!(composer.form, form);
}

#[test]
fn a_second_retry_of_a_row_whose_retry_is_pending_sends_nothing() {
    let failed = Delivery::NotDelivered(NotDeliveredWhy::Unreachable);
    let mut shell = after_sends(&[("uno", failed)]);
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0))));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
    // A double click, or a click while the retry still shows "Sending…":
    // the contact gets the message once.
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0)))),
        Refusal::Busy
    );
    assert!(shell.retrying(key(1), at(0)));
    // The retry was refused: its failed row offers the next try, the row
    // it came from does not.
    answered(&mut shell, 1, "uno", Origin::Retry, Err(SendFault::NotSent));
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0)))),
        Refusal::Busy
    );
    assert!(shell.retrying(key(1), at(0)));
    // The retry went: the row it came from can be sent again.
    let ticket = shell
        .pending_shown(key(1))
        .first()
        .map(|row| row.ticket)
        .expect("the failed retry row");
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::RetryPendingPressed(ticket)),
    );
    let mut outcome = sent_at(9, 1, "uno");
    outcome.slice = slice(vec![
        line(0, Direction::Sent, "uno", 0),
        line(1, Direction::Sent, "uno", 0),
    ]);
    answered(&mut shell, 1, "uno", Origin::Retry, Ok(outcome));
    assert!(!shell.retrying(key(1), at(0)));
}

#[test]
fn retry_of_a_message_that_went_out_is_refused() {
    let mut shell = after_sends(&[("uno", Delivery::Sent)]);
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0)))),
        Refusal::Unexpected
    );
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(7)))),
        Refusal::Unexpected
    );
}

#[test]
fn retry_on_a_paused_contact_asks_for_no_effect() {
    let failed = Delivery::NotDelivered(NotDeliveredWhy::Unreachable);
    let shell = after_sends(&[("uno", failed)]);
    let mut shell = ada_row(shell, |row| row.trust = Trust::KeysChangedVerified);
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(0)))),
        Refusal::Paused
    );
}

#[test]
fn a_failed_send_keeps_not_delivered_after_a_later_send() {
    let failed = Delivery::NotDelivered(NotDeliveredWhy::Unreachable);
    let shell = after_sends(&[("uno", failed), ("dos", Delivery::Sent)]);
    assert_eq!(shell.delivery_at(key(1), at(0)), Some(failed));
    assert_eq!(shell.delivery_at(key(1), at(1)), Some(Delivery::Sent));
}

#[test]
fn sent_shows_under_the_newest_own_row_only() {
    let shell = after_sends(&[
        ("uno", Delivery::Sent),
        ("dos", Delivery::Waiting),
        ("tres", Delivery::Sent),
    ]);
    assert_eq!(shell.delivery_at(key(1), at(0)), None);
    assert_eq!(shell.delivery_at(key(1), at(1)), Some(Delivery::Waiting));
    assert_eq!(shell.delivery_at(key(1), at(2)), Some(Delivery::Sent));
}

#[test]
fn sent_does_not_show_when_a_newer_own_row_is_of_an_earlier_run() {
    // The newest own row is not a send of this run: no "Sent" anywhere.
    let mut shell = after_sends(&[("uno", Delivery::Sent)]);
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(vec![
                line(0, Direction::Sent, "uno", 0),
                line(1, Direction::Sent, "de otro día", 0),
            ])),
        }),
    );
    assert_eq!(shell.delivery_at(key(1), at(0)), None);
    assert_eq!(shell.delivery_at(key(1), at(1)), None);
}

#[test]
fn rows_of_earlier_runs_show_no_line() {
    let shell = chatting(
        listed(),
        1,
        slice(vec![
            line(0, Direction::Sent, "ayer", 0),
            line(1, Direction::Received, "hola", 0),
        ]),
    );
    assert_eq!(shell.delivery_at(key(1), at(0)), None);
    assert_eq!(shell.delivery_at(key(1), at(1)), None);
}

#[test]
fn a_delivery_event_updates_the_send_of_another_chat() {
    let mut shell = after_sends(&[("uno", Delivery::Waiting)]);
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            send: send_ref(1),
            state: Delivery::Sent,
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell
            .sends
            .get(&key(1))
            .and_then(|sends| sends.get(&at(0)))
            .map(|send| send.delivery),
        Some(Delivery::Sent)
    );
}

#[test]
fn a_delivery_of_no_send_of_this_run_changes_nothing() {
    let mut shell = after_sends(&[("uno", Delivery::Waiting)]);
    let before = shell.clone();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            send: send_ref(77),
            state: Delivery::Sent,
        }),
    );
    assert_eq!(shell, before);
}

#[test]
fn the_sends_outlive_a_switch_of_chat() {
    let failed = Delivery::NotDelivered(NotDeliveredWhy::Revoked);
    let mut shell = after_sends(&[("uno", failed)]);
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(vec![line(0, Direction::Sent, "uno", 0)])),
        }),
    );
    assert_eq!(shell.delivery_at(key(1), at(0)), Some(failed));
}

#[test]
fn a_send_answer_after_the_chat_switched_still_keeps_its_state() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    let before_main = shell.main.clone();
    answered(
        &mut shell,
        1,
        "hola",
        Origin::Typed,
        Ok(sent_at(2, 0, "hola")),
    );
    assert_eq!(shell.main, before_main);
    assert!(
        shell
            .sends
            .get(&key(1))
            .is_some_and(|sends| sends.contains_key(&at(0)))
    );
    // A refusal nobody waits for any more is refused.
    let mut later = shell.clone();
    assert_eq!(
        refused(
            &mut later,
            answer(&shell, 1, "x", Origin::Typed, Err(SendFault::NotSent))
        ),
        Refusal::Unexpected
    );
}

#[test]
fn compare_number_in_a_paused_chat_opens_the_comparison_in_the_details() {
    let mut shell = ada_row(with_ada(), |row| row.trust = Trust::KeysChangedVerified);
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ComparePressed));
    assert_eq!(
        effect,
        ShellEffect::LoadNumber {
            op: op(0),
            account: key(1)
        }
    );
    assert_eq!(
        shell.main,
        Main::Contact(Details {
            account: key(1),
            number: Number::Loading(op(0)),
            check: Check::Typing,
        })
    );
}

#[test]
fn a_new_list_keeps_the_open_chat_and_its_route() {
    let mut shell = with_ada();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![held_only(1, "Ada")],
            unreadable: 0,
            more: None,
        }))),
    );
    assert_eq!(conversation(&shell).with, key(1));
    assert_eq!(
        shell.row(key(1)).map(|row| row.route),
        Some(Route::HeldOnly)
    );
    assert!(matches!(
        moved(&mut shell, submit("hola")),
        ShellEffect::Send { .. }
    ));
}

#[test]
fn a_send_that_runs_keeps_its_pending_row_across_a_switch_and_back() {
    let mut shell = with_ada();
    moved(&mut shell, submit("uno"));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(pending(&shell), [("uno".to_owned(), None)]);
    assert!(matches!(
        moved(&mut shell, submit("dos")),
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
    moved(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::DetailsPressed));
    moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    let effect = answered(
        &mut shell,
        1,
        "hola",
        Origin::Typed,
        Err(SendFault::Unreachable),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        pending(&shell),
        [("hola".to_owned(), Some(SendFault::Unreachable))]
    );
}

#[test]
fn a_send_refused_while_another_chat_is_open_waits_in_its_own_composer() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    answered(
        &mut shell,
        1,
        "hola",
        Origin::Typed,
        Err(SendFault::NotSent),
    );
    // The chat of Bruno is untouched; Ada's row holds the text and why.
    assert_eq!(shell.composer(key(2)), Composer::new());
    assert_eq!(shell.pending_shown(key(2)).len(), 0);
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(
        pending(&shell),
        [("hola".to_owned(), Some(SendFault::NotSent))]
    );
}

#[test]
fn a_send_not_stored_shows_its_line_after_the_chat_was_left_and_opened_again() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::DetailsPressed));
    let outcome = SendOutcome {
        row: None,
        saved: false,
        slice: slice(vec![]),
        ..sent_at(4, 0, "hola")
    };
    answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    let local = shell.local_of(key(1));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].text, text("hola"));
    assert_eq!(local[0].delivery, Some((send_ref(4), Delivery::Sent)));
}

#[test]
fn an_answer_with_another_ticket_never_touches_the_send_that_runs() {
    let mut shell = with_ada();
    moved(&mut shell, submit("uno"));
    let first = ticket(&shell, 1);
    answered(
        &mut shell,
        1,
        "uno",
        Origin::Typed,
        Ok(sent_at(1, 0, "uno")),
    );
    moved(&mut shell, submit("dos"));
    let second = ticket(&shell, 1);
    assert_ne!(first, second);
    // A late refusal with the first ticket is nobody's.
    assert_eq!(
        refused(
            &mut shell,
            answer_with(1, "uno", Origin::Typed, first, Err(SendFault::NotSent))
        ),
        Refusal::Unexpected
    );
    // A late success with the first ticket keeps its row but leaves the
    // pending row of the second send as it is.
    let mut late = sent_at(9, 5, "uno");
    late.slice = slice(vec![]);
    moved(
        &mut shell,
        answer_with(1, "uno", Origin::Typed, first, Ok(late)),
    );
    assert_eq!(ticket(&shell, 1), second);
    assert_eq!(pending(&shell), [("dos".to_owned(), None)]);
    assert_eq!(composer(&shell).phase, ComposerPhase::Ready);
}

#[test]
fn a_delivery_event_that_came_before_the_send_answer_is_read_again() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    // The runtime says the send went out before its answer arrives: nobody
    // knows that send yet.
    let before = shell.clone();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            send: send_ref(5),
            state: Delivery::Sent,
        }),
    );
    assert_eq!(shell, before);
    let mut outcome = sent_at(5, 0, "hola");
    outcome.delivery = Delivery::Waiting;
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    assert_eq!(effect, ShellEffect::ReadDelivery(send_ref(5)));
    assert_eq!(shell.delivery_at(key(1), at(0)), Some(Delivery::Waiting));
    let effect = moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::DeliveryRead {
            send: send_ref(5),
            state: Some(Delivery::Sent),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.delivery_at(key(1), at(0)), Some(Delivery::Sent));
}

#[test]
fn a_final_send_answer_reads_nothing_again() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let effect = answered(
        &mut shell,
        1,
        "hola",
        Origin::Typed,
        Ok(sent_at(5, 0, "hola")),
    );
    assert_eq!(effect, ShellEffect::None);
}

#[test]
fn a_stored_send_whose_place_is_unknown_takes_the_newest_own_row_of_the_next_page() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let failed = Delivery::NotDelivered(NotDeliveredWhy::Unreachable);
    let outcome = SendOutcome {
        row: None,
        saved: true,
        delivery: failed,
        slice: slice(vec![]),
        ..sent_at(6, 0, "hola")
    };
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: None
        }
    );
    assert!(conversation(&shell).loading_newest);
    // Not a line of this session: the message is stored.
    assert_eq!(shell.local_of(key(1)), []);
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(vec![
                line(0, Direction::Received, "hola Sam", 0),
                line(1, Direction::Sent, "hola", 0),
            ])),
        }),
    );
    assert_eq!(shell.delivery_at(key(1), at(1)), Some(failed));
    assert!(shell.unplaced.is_empty());
    // It can be sent again from its row.
    assert!(matches!(
        moved(&mut shell, ShellEvent::User(UserEvent::RetryPressed(at(1)))),
        ShellEffect::Send { .. }
    ));
}

#[test]
fn a_stored_send_whose_place_is_unknown_waits_for_the_page_and_follows_its_delivery() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let outcome = SendOutcome {
        row: None,
        saved: true,
        delivery: Delivery::Waiting,
        slice: slice(vec![]),
        ..sent_at(7, 0, "hola")
    };
    // A state that may change is read first; the page comes after it.
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    assert_eq!(effect, ShellEffect::ReadDelivery(send_ref(7)));
    let effect = moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::DeliveryRead {
            send: send_ref(7),
            state: Some(Delivery::Sent),
        }),
    );
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: None
        }
    );
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(vec![line(0, Direction::Sent, "hola", 0)])),
        }),
    );
    assert_eq!(shell.delivery_at(key(1), at(0)), Some(Delivery::Sent));
}
