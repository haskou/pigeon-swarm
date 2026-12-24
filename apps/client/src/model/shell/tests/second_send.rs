// SPDX-License-Identifier: AGPL-3.0-only
//! The second send of a message that no device is known to have: which message
//! offers it, read from the messages of the chat only, and the line under the
//! newest message that waits for a contact who has never written.

use super::composer::{answered, submit, text};
use super::conversation::{chatting, conversation, known_chat, listed};
use super::delivery::{FAILED, again};
use super::unsent::{holds, read, send_of};
use super::{enter, moved, port, refused, user};
use crate::model::shell::{
    Beside, Composer, Link, PortAnswer, Refusal, Shell, ShellEvent, UserEvent,
};
use crate::port::chat::{
    AddedBy, ChatEvent, DeleteUnsentFault, Delivery, Direction, HasWritten, Line, LinkState,
    NotDeliveredWhy, Rest, SendFault, Trust, UnsentTexts,
};
use crate::port::doubles::chat::{key, line, own_line, row, sent_at, slice, told};

/// The two states of a message that can be sent again.
const LOST: [Delivery; 2] = [FAILED, Delivery::NoAnswer];

/// Whether the message at `place` offers "Try again", and what is said beside it.
fn under(shell: &Shell, place: u64) -> (bool, Beside) {
    let drawn = shell.drawn(conversation(shell));
    let one = drawn.iter().find(|one| one.line.at.value() == place);
    let one = one.unwrap_or_else(|| panic!("no message at {place}"));
    (!one.retrying, one.beside)
}

/// It can be sent again.
const OFFERED: (bool, Beside) = (true, Beside::Nothing);
/// Its text is below.
const BELOW: (bool, Beside) = (false, Beside::SameTextBelow);

/// Checks that the message at `place` offers what `expected` says, and that a
/// press on a button that is not there sends nothing.
#[track_caller]
fn assert_under(shell: &Shell, place: u64, expected: (bool, Beside), case: &str) {
    assert_eq!(under(shell, place), expected, "{case}");
    let mut pressed = shell.clone();
    if expected.0 {
        send_of(&moved(&mut pressed, again(place)));
        // A second press before the answer sends nothing.
        assert_eq!(refused(&mut pressed, again(place)), Refusal::Busy, "{case}");
    } else {
        assert_eq!(refused(&mut pressed, again(place)), Refusal::Busy, "{case}");
    }
}

/// An own message "hola" at `place` in `state`.
fn hola(place: u64, state: Delivery) -> Line {
    own_line(place, "hola", told(1, state))
}

/// The chat with Ada with `lines`, just read, and the messages `left` that were
/// not sent.
fn opened(lines: Vec<Line>, left: &[(u64, &str)]) -> Shell {
    chatting(listed(), 1, holds(lines, left))
}

#[test]
fn a_message_whose_text_is_in_a_later_own_message_offers_no_second_send() {
    for lost in LOST {
        let alone = || opened(vec![hola(0, lost)], &[]);
        assert_under(&alone(), 0, OFFERED, "alone");
        // A send of the same text that runs, and one that was refused.
        let mut shell = alone();
        enter(&mut shell, submit("hola"));
        assert_under(&shell, 0, BELOW, "a send runs");
        answered(&mut shell, 1, Err(SendFault::NotSent));
        assert_under(&shell, 0, BELOW, "a send was refused");
        // A stored one, whatever became of it.
        for state in [
            Delivery::Waiting,
            Delivery::Paused,
            Delivery::Sent,
            Delivery::Partly(Rest::Lost),
            Delivery::NotKnown,
            Delivery::NoAnswer,
            FAILED,
            Delivery::NotDelivered(Some(NotDeliveredWhy::Expired)),
        ] {
            let shell = opened(vec![hola(0, lost), hola(1, state)], &[]);
            assert_under(&shell, 0, BELOW, "stored below");
        }
        // One of an earlier run that was not sent.
        let shell = opened(vec![hola(0, lost)], &[(9, "hola")]);
        assert_under(&shell, 0, BELOW, "not sent, below");
    }
}

#[test]
fn only_an_own_message_below_with_the_very_same_text_takes_the_button() {
    for lost in LOST {
        let shell = opened(
            vec![
                hola(0, lost),
                line(1, Direction::Received, "hola", 1),
                own_line(2, "hola ", told(1, Delivery::Sent)),
                own_line(3, "Hola", told(1, Delivery::Sent)),
            ],
            &[(9, "hola!")],
        );
        assert_under(&shell, 0, OFFERED, "others below");
        let shell = opened(vec![hola(0, Delivery::Sent), hola(1, lost)], &[]);
        assert_under(&shell, 1, OFFERED, "an earlier one");
        // A text that cannot be read, and one that stands in the field, are not
        // in the chat.
        let mut page = holds(vec![hola(0, lost)], &[]);
        page.unsent = Some(UnsentTexts {
            texts: Vec::new(),
            unreadable: 1,
        });
        let shell = chatting(listed(), 1, page);
        assert_under(&shell, 0, OFFERED, "not readable");
        let mut shell = opened(vec![hola(0, lost)], &[(9, "hola")]);
        let field = Composer {
            refill: Some(text("hola")),
            unsent: Some(row(9)),
            ..Composer::new()
        };
        shell.composers.insert(key(1), field);
        assert_under(&shell, 0, OFFERED, "in the field");
    }
}

#[test]
fn of_messages_with_one_text_only_the_last_offers_a_second_send() {
    for lost in LOST {
        for second in LOST {
            let lines = vec![hola(0, lost), hola(1, second)];
            let shell = opened(lines.clone(), &[]);
            assert_under(&shell, 0, BELOW, "the first");
            assert_under(&shell, 1, OFFERED, "the last");
            // The same when the second was sent in this run.
            let mut shell = opened(vec![hola(0, lost)], &[]);
            moved(&mut shell, again(0));
            let mut outcome = sent_at(1, "hola");
            outcome.slice = slice(lines);
            answered(&mut shell, 1, Ok(outcome));
            assert!(shell.sent_again.is_empty());
            assert_under(&shell, 0, BELOW, "the first, in this run");
            assert_under(&shell, 1, OFFERED, "the last, in this run");
        }
    }
}

#[test]
fn a_message_sent_again_offers_nothing_before_the_page_shows_the_second() {
    let mut shell = opened(vec![hola(0, FAILED)], &[]);
    moved(&mut shell, again(0));
    let mut outcome = sent_at(1, "hola");
    outcome.slice = slice(vec![hola(0, FAILED)]);
    answered(&mut shell, 1, Ok(outcome));
    assert_under(&shell, 0, (false, Beside::Nothing), "no page yet");
    moved(
        &mut shell,
        read(holds(vec![hola(0, FAILED), hola(1, Delivery::Sent)], &[])),
    );
    assert_under(&shell, 0, BELOW, "the page came");
}

#[test]
fn two_messages_that_were_not_sent_keep_a_button_each() {
    let shell = opened(Vec::new(), &[(8, "hola"), (9, "hola")]);
    for place in [8, 9] {
        let press = user(UserEvent::RetryUnsentPressed(row(place)));
        send_of(&moved(&mut shell.clone(), press));
    }
}

#[test]
fn a_second_text_that_is_deleted_gives_the_button_back() {
    let press = |place| user(UserEvent::DeleteUnsentPressed(row(place)));
    let answer = |place, answer| {
        port(PortAnswer::UnsentDeleted {
            with: key(1),
            row: row(place),
            answer,
        })
    };
    for lost in LOST {
        let mut shell = opened(vec![hola(0, lost)], &[(8, "hola"), (9, "hola")]);
        moved(&mut shell, press(8));
        assert_under(&shell, 0, BELOW, "the deletion runs");
        moved(&mut shell, answer(8, Ok(())));
        assert_under(&shell, 0, BELOW, "a third one has the text");
        moved(&mut shell, press(9));
        moved(&mut shell, answer(9, Err(DeleteUnsentFault::Failed)));
        assert_under(&shell, 0, BELOW, "the deletion failed");
        moved(&mut shell, press(9));
        let kept = shell.clone();
        moved(&mut shell, answer(9, Ok(())));
        assert_under(&shell, 0, OFFERED, "deleted");
        // It was not there: it may have been sent, and only the page says it.
        let mut shell = kept;
        moved(&mut shell, answer(9, Err(DeleteUnsentFault::NotThere)));
        assert_under(&shell, 0, (false, Beside::Nothing), "not there");
        let mut sent = shell.clone();
        moved(
            &mut sent,
            read(holds(vec![hola(0, lost), hola(1, Delivery::Sent)], &[])),
        );
        assert_under(&sent, 0, BELOW, "it was sent");
        moved(&mut shell, read(holds(vec![hola(0, lost)], &[])));
        assert_under(&shell, 0, OFFERED, "it was deleted elsewhere");
    }
}

/// The places of the messages of Ada that say that only a few messages can go out
/// until she answers.
fn until_answer(shell: &Shell) -> Vec<u64> {
    shell
        .drawn(conversation(shell))
        .iter()
        .filter(|one| one.beside == Beside::UntilAnswer)
        .map(|one| one.line.at.value())
        .collect()
}

/// No message says it.
const NOWHERE: [u64; 0] = [];

/// Own messages in `states`, from place 0, each with its place as its text.
fn own(states: &[Delivery]) -> Vec<Line> {
    (0..)
        .zip(states)
        .map(|(place, state)| own_line(place, &format!("text {place}"), told(1, *state)))
        .collect()
}

#[test]
fn only_the_newest_waiting_message_says_that_a_few_can_go_out_until_an_answer() {
    let chat = |lines| known_chat(AddedBy::Username, HasWritten::NoneStored, lines);
    let mut shell = chat(own(&[Delivery::Waiting; 3]));
    assert_eq!(until_answer(&shell), [2]);
    // One that is typed now is no stored message yet.
    let mut typed = shell.clone();
    enter(&mut typed, submit("hola"));
    assert_eq!(until_answer(&typed), [2]);
    answered(&mut typed, 1, Err(SendFault::NotSent));
    assert_eq!(until_answer(&typed), [2]);
    // The last one goes out: the line is under the one before it.
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            with: key(1),
            row: row(2),
            told: told(2, Delivery::Sent),
        }),
    );
    assert_eq!(until_answer(&shell), [1]);
    // A copy that waits for some places only is no message that waits.
    for other in [Delivery::Partly(Rest::Waiting), Delivery::Paused, FAILED] {
        let shell = chat(own(&[Delivery::Waiting, other]));
        assert_eq!(until_answer(&shell), [0], "{other:?}");
    }
    assert_eq!(until_answer(&chat(own(&[Delivery::Sent, FAILED]))), NOWHERE);
}

#[test]
fn nothing_is_said_of_an_answer_unless_the_library_says_that_none_came() {
    let waits = || own(&[Delivery::Waiting]);
    let none = HasWritten::NoneStored;
    let ways = [AddedBy::Card, AddedBy::Username, AddedBy::NotKnown];
    for way in ways {
        assert_eq!(
            until_answer(&known_chat(way, none, waits())),
            [0],
            "{way:?}"
        );
        for written in [HasWritten::Yes, HasWritten::NotKnown] {
            let shell = known_chat(way, written, waits());
            assert_eq!(until_answer(&shell), NOWHERE, "{way:?} {written:?}");
        }
    }
    let known = |lines| known_chat(AddedBy::Username, none, lines);
    let mut heard = waits();
    heard.push(line(1, Direction::Received, "hi", 1));
    assert_eq!(until_answer(&known(heard)), NOWHERE);
    // The app does not send it again by itself, so it promises nothing.
    let mut closed = known(waits());
    closed.link = Link::Open(LinkState::Closed);
    assert_eq!(until_answer(&closed), NOWHERE);
    let mut paused = known(waits());
    paused.contacts.rows[0].trust = Trust::KeysChangedVerified;
    assert_eq!(until_answer(&paused), NOWHERE);
}
