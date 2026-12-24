// SPDX-License-Identifier: AGPL-3.0-only
//! The own messages after their send: the state of each on its own line, what
//! the view says of them, and "Try again" under one that was not delivered.

use super::composer::{ada_row, answer, answered, composer, submit, text, ticket, with_ada};
use super::conversation::{chatting, conversation, listed};
use super::{moved, refused, reload};
use crate::model::shell::{
    ComposerPhase, Link, Mark, Origin, PausedPlace, PortAnswer, Refusal, Shell, ShellEffect,
    ShellEvent, UserEvent,
};
use crate::port::chat::{
    ChatEvent, ContactLine, Delivery, Direction, HistoryFault, HistorySlice, Line, LinkState,
    NotDeliveredWhy, Rest, SendFault, SendOutcome, StartFault, Told, Trust,
};
use crate::port::doubles::chat::{at, contact, key, line, own_line, row, sent_at, slice, told};

/// A message no device is known to have.
pub(super) const FAILED: Delivery = Delivery::NotDelivered(None);

/// `state` with `number`, which can still change.
const fn open(number: u64, state: Delivery) -> Told {
    Told {
        state,
        number,
        open: true,
    }
}

/// The chat with Ada whose own messages have `states`, oldest first; the text
/// of each is its place.
pub(super) fn with_states(states: &[Delivery]) -> Shell {
    chatting(listed(), 1, slice(lines_of(states)))
}

/// Own lines with `states`, from place 0.
fn lines_of(states: &[Delivery]) -> Vec<Line> {
    (0..)
        .zip(states)
        .map(|(place, state)| own_line(place, &format!("text {place}"), told(1, *state)))
        .collect()
}

/// The answer of a page of the chat with Ada.
fn page(older: Option<u64>, answer: Result<HistorySlice, HistoryFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: older.map(at),
        answer,
    })
}

/// The event that the message at `place` to `byte` is now `now`.
fn changed(byte: u8, place: u64, now: Told) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::Delivery {
        with: key(byte),
        row: row(place),
        told: now,
    })
}

/// "Try again" under the message at `place`.
pub(super) fn again(place: u64) -> ShellEvent {
    ShellEvent::User(UserEvent::RetryPressed(row(place)))
}

/// What the view says of each message it draws, with its place.
fn marks(shell: &Shell) -> Vec<(u64, Option<Mark>)> {
    shell
        .drawn(conversation(shell))
        .iter()
        .map(|drawn| (drawn.line.at.value(), drawn.mark))
        .collect()
}

/// The state held for the message at `place`.
fn state_at(shell: &Shell, place: u64) -> Option<Delivery> {
    conversation(shell)
        .lines
        .get(&at(place))
        .and_then(|line| line.delivery)
        .map(|told| told.state)
}

#[test]
fn a_sent_answer_shows_the_page_and_the_state_of_the_message() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Ok(sent_at(0, "hola")));
    // A state that is final is not read again; the chats of the column are.
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert_eq!(composer(&shell).phase, ComposerPhase::Ready);
    assert_eq!(composer(&shell).form, 1);
    assert_eq!(marks(&shell), [(0, Some(Mark::Under(Delivery::Sent)))]);
}

#[test]
fn a_finished_send_holds_no_text() {
    let mut shell = with_ada();
    let before = shell.clone();
    moved(&mut shell, submit("a planted text"));
    assert!(
        !shell.pending.is_empty(),
        "the control: it is held meanwhile"
    );
    // Its page could not be read, so no line of the history holds it either.
    let outcome = SendOutcome {
        slice: slice(vec![]),
        ..sent_at(0, "a planted text")
    };
    answered(&mut shell, 1, "a planted text", Origin::Typed, Ok(outcome));
    assert!(shell.pending.is_empty());
    assert!(shell.local.is_empty());
    assert!(shell.sent_again.is_empty());
    assert_eq!(conversation(&shell).lines, conversation(&before).lines);
    assert_eq!(composer(&shell).refill, None);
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
fn a_send_to_keys_that_changed_warns_and_stays_on() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    let outcome = SendOutcome {
        warned: true,
        ..sent_at(0, "hola")
    };
    answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome));
    assert!(conversation(&shell).warned);
    assert_eq!(composer(&shell).phase, ComposerPhase::Ready);
}

#[test]
fn a_failed_page_after_a_send_leaves_the_state_of_the_older_message() {
    let mut shell = with_states(&[FAILED]);
    moved(&mut shell, submit("dos"));
    let outcome = SendOutcome {
        slice: slice(vec![]),
        ..sent_at(1, "dos")
    };
    // The page that came with the answer was not read: it is asked for again.
    let effect = answered(&mut shell, 1, "dos", Origin::Typed, Ok(outcome));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: None
        }
    );
    // The new message takes nothing from the older one, neither now, nor when
    // that page fails too, nor when it comes.
    let failed = [(0, Some(Mark::Under(FAILED)))];
    assert_eq!(marks(&shell), failed);
    moved(&mut shell, page(None, Err(HistoryFault::Store)));
    assert_eq!(marks(&shell), failed);
    moved(
        &mut shell,
        page(None, Ok(slice(lines_of(&[FAILED, Delivery::Sent])))),
    );
    assert_eq!(
        marks(&shell),
        [
            (0, Some(Mark::Under(FAILED))),
            (1, Some(Mark::Under(Delivery::Sent))),
        ]
    );
}

#[test]
fn two_equal_texts_keep_their_own_states() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![
            own_line(0, "ok", told(1, Delivery::Waiting)),
            own_line(1, "ok", told(2, Delivery::Waiting)),
        ]),
    );
    moved(&mut shell, changed(1, 0, told(3, FAILED)));
    assert_eq!(state_at(&shell, 0), Some(FAILED));
    assert_eq!(state_at(&shell, 1), Some(Delivery::Waiting));
}

#[test]
fn a_state_with_a_lower_number_changes_nothing() {
    let mut shell = with_ada();
    let first = own_line(0, "hola", open(4, Delivery::Waiting));
    moved(&mut shell, page(None, Ok(slice(vec![first.clone()]))));
    moved(&mut shell, changed(1, 0, open(6, Delivery::Sent)));
    // An event and a page that were given out before that one come late.
    moved(&mut shell, changed(1, 0, open(5, Delivery::NotKnown)));
    assert_eq!(state_at(&shell, 0), Some(Delivery::Sent));
    moved(&mut shell, page(None, Ok(slice(vec![first]))));
    assert_eq!(state_at(&shell, 0), Some(Delivery::Sent));
    // The control: a later one is taken, from an event and from a page.
    moved(&mut shell, changed(1, 0, open(7, Delivery::NoAnswer)));
    assert_eq!(state_at(&shell, 0), Some(Delivery::NoAnswer));
    let later = own_line(0, "hola", open(8, FAILED));
    moved(&mut shell, page(None, Ok(slice(vec![later]))));
    assert_eq!(state_at(&shell, 0), Some(FAILED));
}

#[test]
fn a_message_that_could_not_be_read_keeps_the_state_its_line_has() {
    let mut shell = with_states(&[FAILED]);
    moved(&mut shell, changed(1, 0, Told::NOT_READ));
    let unread = own_line(0, "text 0", Told::NOT_READ);
    moved(&mut shell, page(None, Ok(slice(vec![unread.clone()]))));
    assert_eq!(marks(&shell), [(0, Some(Mark::Under(FAILED)))]);
    // "Try again" is still there.
    let effect = moved(&mut shell, again(0));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
    // The control: a line that has no state claims nothing.
    let shell = chatting(listed(), 1, slice(vec![unread]));
    assert_eq!(marks(&shell), [(0, Some(Mark::Under(Delivery::NotKnown)))]);
}

#[test]
fn a_reset_page_keeps_the_newer_state_of_a_message_it_still_holds() {
    let mut shell = with_ada();
    let held = own_line(3, "hola", open(4, Delivery::Waiting));
    moved(&mut shell, page(None, Ok(slice(vec![held.clone()]))));
    moved(&mut shell, changed(1, 3, open(6, Delivery::Sent)));
    // The history became shorter: the same message has another place now.
    let reset = HistorySlice {
        lines: vec![Line { at: at(0), ..held }],
        reset: true,
        contact: None,
    };
    moved(&mut shell, page(None, Ok(reset)));
    assert_eq!(state_at(&shell, 0), Some(Delivery::Sent));
}

#[test]
fn a_change_of_a_message_of_another_chat_changes_nothing_here() {
    let mut shell = with_states(&[Delivery::Waiting]);
    let before = shell.clone();
    // The same key under another contact, and another key under this one.
    moved(&mut shell, changed(2, 0, told(9, Delivery::Sent)));
    moved(&mut shell, changed(1, 7, told(9, Delivery::Sent)));
    assert_eq!(shell, before);
    moved(&mut shell, changed(1, 0, told(9, Delivery::Sent)));
    assert_eq!(state_at(&shell, 0), Some(Delivery::Sent));
}

#[test]
fn an_open_state_that_came_into_view_is_read_once_more() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    // The runtime says the message went out before its answer arrives: its
    // line is not here yet.
    let before = shell.clone();
    moved(&mut shell, changed(1, 0, open(5, Delivery::Sent)));
    assert_eq!(shell, before);
    let mut outcome = sent_at(0, "hola");
    outcome.slice = slice(vec![own_line(0, "hola", open(4, Delivery::Waiting))]);
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Ok(outcome.clone()));
    assert_eq!(
        effect,
        ShellEffect::ReadDelivery {
            with: key(1),
            rows: vec![row(0)],
        }
    );
    let effect = moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::DeliveryRead {
            with: key(1),
            rows: vec![(row(0), open(5, Delivery::Sent))],
        }),
    );
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert_eq!(state_at(&shell, 0), Some(Delivery::Sent));
    // It is in view now, so a page that brings it again asks for nothing.
    let effect = moved(&mut shell, page(None, Ok(outcome.slice)));
    assert_eq!(effect, ShellEffect::None);
}

#[test]
fn the_first_page_reads_its_open_states_and_then_the_devices() {
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let waits = own_line(0, "hola", open(1, Delivery::Waiting));
    let effect = moved(&mut shell, page(None, Ok(slice(vec![waits]))));
    assert!(
        matches!(&effect, ShellEffect::ReadDelivery { rows, .. } if *rows == [row(0)]),
        "{effect:?}"
    );
    let read = |rows| ShellEvent::Port(PortAnswer::DeliveryRead { with: key(1), rows });
    let effect = moved(&mut shell, read(Vec::new()));
    assert!(
        matches!(effect, ShellEffect::LoadDevices { .. }),
        "{effect:?}"
    );
    // Once only: a later read of states asks for no devices.
    assert_eq!(moved(&mut shell, read(Vec::new())), ShellEffect::None);
}

#[test]
fn sent_shows_under_the_newest_own_message_only() {
    let shell = with_states(&[Delivery::Sent, Delivery::Waiting, Delivery::Sent]);
    assert_eq!(
        marks(&shell),
        [
            (0, None),
            (1, Some(Mark::Under(Delivery::Waiting))),
            (2, Some(Mark::Under(Delivery::Sent))),
        ]
    );
}

#[test]
fn every_state_but_sent_shows_under_its_own_message() {
    for state in [
        Delivery::Waiting,
        Delivery::Paused,
        Delivery::Partly(Rest::Waiting),
        Delivery::Partly(Rest::Paused),
        Delivery::Partly(Rest::NoAnswer),
        Delivery::Partly(Rest::Lost),
        Delivery::NoAnswer,
        FAILED,
        Delivery::NotDelivered(Some(NotDeliveredWhy::Expired)),
    ] {
        let shell = with_states(&[state, Delivery::Sent]);
        assert_eq!(marks(&shell)[0], (0, Some(Mark::Under(state))));
    }
}

#[test]
fn a_received_message_has_no_mark_and_takes_none() {
    let shell = chatting(
        listed(),
        1,
        slice(vec![
            own_line(0, "hola", told(1, Delivery::Sent)),
            line(1, Direction::Received, "hi", 0),
        ]),
    );
    assert_eq!(
        marks(&shell),
        [(0, Some(Mark::Under(Delivery::Sent))), (1, None)]
    );
}

#[test]
fn messages_of_an_earlier_run_show_their_state() {
    // Nothing was sent in this run: the page alone brings the states.
    let shell = with_states(&[FAILED, Delivery::Waiting, Delivery::Sent]);
    assert!(shell.pending.is_empty());
    assert_eq!(
        marks(&shell),
        [
            (0, Some(Mark::Under(FAILED))),
            (1, Some(Mark::Under(Delivery::Waiting))),
            (2, Some(Mark::Under(Delivery::Sent))),
        ]
    );
}

#[test]
fn a_message_whose_delivery_is_not_known_does_not_look_sent() {
    const UNKNOWN: Delivery = Delivery::NotKnown;
    const UNDER: Option<Mark> = Some(Mark::Under(UNKNOWN));
    const ABOVE: Option<Mark> = Some(Mark::NotKnownAbove);
    let rows: [(&[Delivery], &[Option<Mark>]); 7] = [
        // The newest own message always has its own line.
        (&[UNKNOWN], &[UNDER]),
        (&[UNKNOWN, UNKNOWN], &[ABOVE, UNDER]),
        // The old stretch has one line, after its last message.
        (
            &[UNKNOWN, UNKNOWN, Delivery::Sent],
            &[None, ABOVE, Some(Mark::Under(Delivery::Sent))],
        ),
        // Any other state ends the stretch: what comes after has its line.
        (
            &[UNKNOWN, Delivery::Sent, UNKNOWN, Delivery::Sent],
            &[ABOVE, None, UNDER, Some(Mark::Under(Delivery::Sent))],
        ),
        (
            &[UNKNOWN, FAILED, UNKNOWN],
            &[ABOVE, Some(Mark::Under(FAILED)), UNDER],
        ),
        (
            &[Delivery::Sent, UNKNOWN, Delivery::Sent],
            &[None, UNDER, Some(Mark::Under(Delivery::Sent))],
        ),
        // The control: a message with no line is a sent one, and only that.
        (
            &[Delivery::Sent, Delivery::Sent],
            &[None, Some(Mark::Under(Delivery::Sent))],
        ),
    ];
    for (states, expected) in rows {
        let marks: Vec<Option<Mark>> = marks(&with_states(states))
            .into_iter()
            .map(|(_, mark)| mark)
            .collect();
        assert_eq!(marks, expected, "{states:?}");
    }
}

#[test]
fn a_message_the_runtime_gave_no_state_of_is_not_known() {
    let mut stateless = own_line(0, "hola", told(1, Delivery::Sent));
    stateless.delivery = None;
    let shell = chatting(listed(), 1, slice(vec![stateless]));
    assert_eq!(marks(&shell), [(0, Some(Mark::Under(Delivery::NotKnown)))]);
}

#[test]
fn a_received_message_does_not_break_the_stretch_nothing_is_known_of() {
    let shell = chatting(
        listed(),
        1,
        slice(vec![
            own_line(0, "uno", told(1, Delivery::NotKnown)),
            line(1, Direction::Received, "hi", 0),
            own_line(2, "dos", told(1, Delivery::NotKnown)),
            line(3, Direction::Received, "hey", 0),
            own_line(4, "tres", told(1, Delivery::Sent)),
        ]),
    );
    assert_eq!(
        marks(&shell),
        [
            (0, None),
            (1, None),
            (2, Some(Mark::NotKnownAbove)),
            (3, None),
            (4, Some(Mark::Under(Delivery::Sent))),
        ]
    );
}

#[test]
fn older_messages_that_load_move_the_line_of_the_stretch() {
    let states = [
        Delivery::Sent,
        Delivery::NotKnown,
        Delivery::NotKnown,
        Delivery::Sent,
    ];
    let lines = lines_of(&states);
    let mut shell = chatting(listed(), 1, slice(lines[1..].to_vec()));
    assert_eq!(marks(&shell)[1], (2, Some(Mark::NotKnownAbove)));
    // A sent message over them: the line would now speak for it too.
    moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    moved(&mut shell, page(Some(1), Ok(slice(lines[..1].to_vec()))));
    assert_eq!(
        marks(&shell),
        [
            (0, None),
            (1, Some(Mark::Under(Delivery::NotKnown))),
            (2, Some(Mark::Under(Delivery::NotKnown))),
            (3, Some(Mark::Under(Delivery::Sent))),
        ]
    );
}

#[test]
fn try_again_sends_the_text_it_is_drawn_under() {
    let mut shell = with_states(&[FAILED, FAILED, Delivery::Sent]);
    let form = composer(&shell).form;
    let effect = moved(&mut shell, again(1));
    assert_eq!(
        effect,
        ShellEffect::Send {
            to: key(1),
            text: text("text 1"),
            origin: Origin::Retry,
            ticket: ticket(&shell, 1),
        }
    );
    // A retry draws no new form: what the person types meanwhile stays.
    assert_eq!(composer(&shell).form, form);
}

#[test]
fn try_again_is_off_once_the_new_send_is_stored() {
    let mut shell = with_states(&[FAILED, FAILED]);
    let offers = |shell: &Shell| -> Vec<bool> {
        shell
            .drawn(conversation(shell))
            .iter()
            .map(|drawn| !drawn.retrying)
            .collect()
    };
    assert_eq!(offers(&shell), [true, true]);
    let effect = moved(&mut shell, again(0));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
    // A second press while the send runs: the contact gets the message once.
    assert_eq!(offers(&shell), [false, true]);
    assert_eq!(refused(&mut shell, again(0)), Refusal::Busy);
    // The send was refused: its failed row offers the next try, the message it
    // came from does not.
    answered(
        &mut shell,
        1,
        "text 0",
        Origin::Retry,
        Err(SendFault::NotSent),
    );
    assert_eq!(refused(&mut shell, again(0)), Refusal::Busy);
    let failed = shell.pending_of(key(1))[0].ticket;
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::RetryPendingPressed(failed)),
    );
    let mut outcome = sent_at(2, "text 0");
    outcome.slice = slice(lines_of(&[FAILED, FAILED, Delivery::Sent]));
    answered(&mut shell, 1, "text 0", Origin::Retry, Ok(outcome));
    // It went: the old message keeps its state and offers nothing more, also
    // after the chat was left and opened again.
    assert_eq!(offers(&shell), [false, true, true]);
    assert_eq!(refused(&mut shell, again(0)), Refusal::Busy);
    assert_eq!(state_at(&shell, 0), Some(FAILED));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    moved(
        &mut shell,
        page(None, Ok(slice(lines_of(&[FAILED, FAILED, Delivery::Sent])))),
    );
    assert_eq!(offers(&shell), [false, true, true]);
}

#[test]
fn a_message_a_device_may_have_is_never_sent_again() {
    for state in [
        Delivery::Waiting,
        Delivery::Sent,
        Delivery::Paused,
        Delivery::Partly(Rest::Waiting),
        Delivery::Partly(Rest::Paused),
        Delivery::Partly(Rest::NoAnswer),
        Delivery::Partly(Rest::Lost),
        Delivery::NoAnswer,
        Delivery::NotKnown,
    ] {
        let mut shell = with_states(&[state]);
        assert_eq!(
            refused(&mut shell, again(0)),
            Refusal::Unexpected,
            "{state:?}"
        );
    }
    let mut shell = with_states(&[FAILED]);
    assert_eq!(refused(&mut shell, again(7)), Refusal::Unexpected);
    // The control: the one state that offers it.
    let effect = moved(&mut shell, again(0));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
}

#[test]
fn retry_on_a_paused_contact_asks_for_no_effect() {
    let mut shell = ada_row(with_states(&[FAILED]), |row| {
        row.trust = Trust::KeysChangedVerified;
    });
    assert_eq!(refused(&mut shell, again(0)), Refusal::Paused);
}

#[test]
fn a_closed_account_during_a_send_offers_no_second_send() {
    for (origin, first) in [(Origin::Typed, submit("hola")), (Origin::Retry, again(0))] {
        for (fault, offered) in [
            (SendFault::Closed, false),
            // The control: a send that surely did not go out offers one.
            (SendFault::NotSent, true),
        ] {
            let mut shell = with_states(&[FAILED]);
            moved(&mut shell, first.clone());
            answered(&mut shell, 1, "hola", origin, Err(fault));
            let failed = shell.pending_of(key(1))[0].clone();
            assert_eq!(failed.failed, Some(fault));
            let press = ShellEvent::User(UserEvent::RetryPendingPressed(failed.ticket));
            if offered {
                moved(&mut shell, press);
            } else {
                assert_eq!(refused(&mut shell, press), Refusal::Unexpected);
                // Nor from the message a retry came from.
                if origin == Origin::Retry {
                    assert_eq!(refused(&mut shell, again(0)), Refusal::Busy);
                }
            }
        }
    }
}

#[test]
fn a_send_answer_after_the_chat_switched_leaves_the_open_chat_as_it_is() {
    let mut shell = with_ada();
    moved(&mut shell, submit("hola"));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    let before_main = shell.main.clone();
    let effect = answered(&mut shell, 1, "hola", Origin::Typed, Ok(sent_at(0, "hola")));
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert_eq!(shell.main, before_main);
    assert!(shell.pending.is_empty());
    // A refusal nobody waits for any more is refused.
    let late = answer(&shell, 1, "x", Origin::Typed, Err(SendFault::NotSent));
    assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
}

#[test]
fn the_app_sends_again_only_with_an_open_inbox_and_to_a_contact_that_is_not_paused() {
    for (link, runs) in [
        (Link::Open(LinkState::Connected), true),
        (Link::Open(LinkState::Partly), true),
        // The node does not answer now: the app goes on by itself.
        (Link::Open(LinkState::Unreachable), true),
        (Link::Open(LinkState::DeviceRemoved), false),
        (Link::Open(LinkState::Closed), false),
        (Link::Opening, false),
        // It is opened by itself once its node is back.
        (Link::OpenFailed(StartFault::Unreachable), true),
        (Link::OpenFailed(StartFault::Refused), false),
    ] {
        let shell = Shell {
            link,
            ..Shell::new()
        };
        for (trust, takes) in [
            (Trust::Verified, true),
            (Trust::NotVerified, true),
            (Trust::KeysChangedNotVerified, true),
            (Trust::KeysChangedVerified, false),
        ] {
            let row = ContactLine {
                trust,
                ..contact(1, "Ada")
            };
            assert_eq!(shell.app_retries(&row), runs && takes, "{link:?} {trust:?}");
        }
    }
}

/// The places of the messages that are drawn as the newest paused one.
fn loud(shell: &Shell) -> Vec<u64> {
    shell
        .drawn(conversation(shell))
        .iter()
        .filter(|drawn| drawn.paused == PausedPlace::Newest)
        .map(|drawn| drawn.line.at.value())
        .collect()
}

#[test]
fn only_the_newest_paused_message_of_a_chat_is_loud() {
    const PARTLY: Delivery = Delivery::Partly(Rest::Paused);
    for (states, newest) in [
        (&[Delivery::Paused; 5][..], Some(4)),
        // Both states count together, and another state after them or between
        // them changes nothing.
        (&[Delivery::Paused, PARTLY], Some(1)),
        (&[PARTLY, Delivery::Waiting, Delivery::Paused], Some(2)),
        (&[Delivery::Paused, Delivery::Sent], Some(0)),
        (&[Delivery::Waiting, FAILED, Delivery::Sent], None),
    ] {
        let shell = with_states(states);
        assert_eq!(loud(&shell), Vec::from_iter(newest), "{states:?}");
    }
    // The newest one goes out: the one before it says what to do now.
    let mut shell = with_states(&[Delivery::Paused, Delivery::Paused]);
    moved(&mut shell, changed(1, 1, told(2, Delivery::Sent)));
    assert_eq!(loud(&shell), [0]);
}

#[test]
fn a_paused_message_is_paused_after_a_restart_with_the_node_away() {
    // The node does not answer the open: no resend runs, and the page and the
    // trust come from the store.
    let mut shell = ada_row(with_states(&[Delivery::Paused]), |row| {
        row.trust = Trust::KeysChangedVerified;
    });
    shell.link = Link::OpenFailed(StartFault::Unreachable);
    assert_eq!(marks(&shell), [(0, Some(Mark::Under(Delivery::Paused)))]);
    assert_eq!(loud(&shell), [0]);
    let row = shell.row(key(1)).cloned().expect("the row of Ada");
    assert!(!shell.app_retries(&row));
}
