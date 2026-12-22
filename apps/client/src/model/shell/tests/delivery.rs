// SPDX-License-Identifier: AGPL-3.0-only
//! The sends of this run: what the answer of each leaves, the state under each
//! own message, and "Try again" under one that was not delivered.

use super::composer::{ada_row, answer, answered, composer, submit, text, ticket, with_ada};
use super::conversation::{chatting, conversation, listed};
use super::{moved, refused, reload};
use crate::model::shell::{
    ComposerPhase, Origin, PortAnswer, Refusal, RunSend, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    ChatEvent, Delivery, Direction, NotDeliveredWhy, SendFault, SendOutcome, Trust,
};
use crate::port::doubles::chat::{at, key, line, send_ref, sent_at, slice};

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
