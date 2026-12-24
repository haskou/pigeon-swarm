// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the open chat: which messages wait while it is out of view, what
//! brings them, and which answers of the page are dropped.

use super::conversation::{chatting, conversation, listed};
use super::{moved, refused};
use crate::model::shell::{
    EndPlace, Growth, MessageKey, Origin, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent,
    UserEvent,
};
use crate::port::chat::{ChatEvent, Direction, HistorySlice, Line, MessageText, NotSavedWhy};
use crate::port::doubles::chat::{at, key, line, own_line, row, sent_at, slice, told};
use crate::text::cut::LINES_PER_PIECE;

/// A chat with three messages, the newest at place 7.
fn open() -> Shell {
    let received = |place| line(place, Direction::Received, "x", place);
    chatting(
        listed(),
        1,
        slice(vec![received(5), received(6), received(7)]),
    )
}

/// The page says of the mark it shows now whether it is in view.
fn end(shell: &mut Shell, in_view: bool) {
    let place = conversation(shell).end_place().expect("an end mark");
    let effect = moved(shell, ShellEvent::End { place, in_view });
    let marks = matches!(effect, ShellEffect::MarkShown { .. });
    assert!(
        effect == ShellEffect::None || in_view && marks,
        "{effect:?}"
    );
}

/// The page read for the answer with `lines`.
fn page(older: Option<u64>, lines: HistorySlice) -> ShellEvent {
    ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: older.map(at),
        answer: Ok(lines),
    })
}

/// A message of the contact, stored at `place`, and the page that brings it.
fn receives(shell: &mut Shell, place: u64) {
    moved(
        shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    let new = line(place, Direction::Received, "new", place);
    moved(shell, page(None, slice(vec![new])));
}

/// The places of the messages that are drawn.
fn drawn(shell: &Shell) -> Vec<u64> {
    let chat = conversation(shell);
    shell
        .drawn(chat)
        .iter()
        .map(|one| one.line.at.value())
        .collect()
}

#[test]
fn a_message_that_comes_while_the_end_is_in_view_is_drawn_at_once() {
    let mut shell = open();
    end(&mut shell, true);
    receives(&mut shell, 8);
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
}

#[test]
fn a_message_that_comes_while_the_end_is_out_of_view_waits_until_it_is_in_view() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    receives(&mut shell, 9);
    assert_eq!(drawn(&shell), [5, 6, 7]);
    assert_eq!(conversation(&shell).lines.len(), 5, "both are kept");
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9]);
}

#[test]
fn while_the_page_has_said_nothing_of_this_message_no_message_waits() {
    let mut shell = open();
    receives(&mut shell, 8);
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
    end(&mut shell, true);
    receives(&mut shell, 9);
    // The mark of message 9 has not answered: what was said of 8 does not hold
    // for it.
    receives(&mut shell, 10);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9, 10]);
}

#[test]
fn an_older_page_is_drawn_while_the_end_is_out_of_view() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    let older = line(4, Direction::Received, "x", 4);
    moved(&mut shell, page(Some(5), slice(vec![older])));
    assert_eq!(drawn(&shell), [4, 5, 6, 7]);
}

#[test]
fn an_own_message_is_drawn_at_once_and_brings_the_ones_that_wait() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    sends(&mut shell);
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
    assert_eq!(shell.pending_of(key(1)).len(), 1);
}

/// The person sends "hola" to the contact.
fn sends(shell: &mut Shell) {
    moved(
        shell,
        ShellEvent::User(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new("hola".to_owned()),
        }),
    );
}

#[test]
fn a_send_while_the_end_is_out_of_view_draws_the_list_anew_from_its_end() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    let before = conversation(&shell).clone();
    let mark = before.end_place().expect("an end mark");
    sends(&mut shell);
    let chat = conversation(&shell);
    assert_eq!(chat.starts(), before.starts() + 1);
    assert_eq!(chat.opening, before.opening, "it is the same chat");
    assert!(chat.hold().is_none());
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
    // What the page said of the list before says nothing of this one.
    let late = ShellEvent::End {
        place: mark,
        in_view: false,
    };
    assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
}

#[test]
fn a_send_at_the_end_and_a_message_of_the_contact_leave_the_list_as_it_is() {
    for in_view in [Some(true), None] {
        let mut shell = open();
        if let Some(in_view) = in_view {
            end(&mut shell, in_view);
        }
        sends(&mut shell);
        assert_eq!(conversation(&shell).starts(), 0, "the box follows its end");
    }
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    let chat = conversation(&shell);
    assert_eq!((chat.starts(), chat.hold()), (0, None));
}

#[test]
fn an_answered_send_does_not_draw_the_messages_that_wait() {
    // The person scrolled up again before the send answered.
    let mut shell = open();
    end(&mut shell, true);
    sends(&mut shell);
    end(&mut shell, false);
    let ticket = shell.pending_of(key(1))[0].ticket;
    let mut outcome = sent_at(9, "hola");
    let new = line(8, Direction::Received, "new", 8);
    outcome.slice.lines.insert(0, new);
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::Sent {
            to: key(1),
            text: MessageText::new("hola".to_owned()),
            origin: Origin::Typed,
            ticket,
            answer: Ok(outcome),
        }),
    );
    assert_eq!(drawn(&shell), [5, 6, 7, 9], "the own one stays drawn");
    let place = conversation(&shell).end_place().expect("an end mark");
    assert_eq!(place.at, at(7), "message 8 was not drawn yet");
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9]);
}

/// The press on the button over the end of the chat.
const NEWEST: ShellEvent = ShellEvent::User(UserEvent::NewestPressed);

#[test]
fn the_button_over_the_end_is_there_only_while_the_page_says_that_the_end_is_out_of_view() {
    let mut shell = open();
    let offers = |shell: &Shell| conversation(shell).offers_the_end();
    assert!(!offers(&shell), "the page said nothing yet");
    end(&mut shell, true);
    assert!(!offers(&shell));
    assert_eq!(refused(&mut shell, NEWEST), Refusal::Unexpected);
    end(&mut shell, false);
    assert!(offers(&shell));
    receives(&mut shell, 8);
    assert!(offers(&shell), "the message waits, the mark is the same");
    end(&mut shell, true);
    assert!(!offers(&shell), "the new mark did not answer yet");
    end(&mut shell, false);
    assert!(offers(&shell));
}

#[test]
fn the_button_over_the_end_draws_the_list_anew_and_gives_the_focus_once() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    assert_eq!(moved(&mut shell, NEWEST), ShellEffect::None);
    let chat = conversation(&shell);
    assert_eq!(chat.starts(), 1);
    assert!(chat.takes_focus());
    assert!(!chat.offers_the_end());
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
    end(&mut shell, true);
    let chat = conversation(&shell);
    assert!(!chat.takes_focus());
    assert_eq!(chat.starts(), 1);
}

#[test]
fn the_button_over_the_end_takes_no_press_under_a_dialog() {
    let mut shell = open();
    end(&mut shell, false);
    moved(&mut shell, ShellEvent::User(UserEvent::AddPressed));
    assert_eq!(refused(&mut shell, NEWEST), Refusal::Unexpected);
}

#[test]
fn an_own_message_read_from_the_history_never_waits() {
    let mut shell = open();
    end(&mut shell, false);
    let own = Line {
        time_ms: 9,
        ..own_line(9, "own", told(1, crate::port::chat::Delivery::Sent))
    };
    let new = line(8, Direction::Received, "new", 8);
    moved(&mut shell, page(None, slice(vec![new, own])));
    assert_eq!(drawn(&shell), [5, 6, 7, 9]);
}

#[test]
fn a_message_this_device_could_not_store_waits_too() {
    let mut shell = open();
    let arrives = |text: &str| {
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new(text.to_owned()),
        })
    };
    moved(&mut shell, arrives("before"));
    end(&mut shell, false);
    moved(&mut shell, arrives("after"));
    let count = |shell: &Shell| shell.drawn_local(conversation(shell)).len();
    assert_eq!(count(&shell), 1);
    assert_eq!(shell.local_of(key(1)).len(), 2);
    end(&mut shell, true);
    assert_eq!(count(&shell), 2);
}

#[test]
fn a_history_that_was_numbered_anew_is_drawn_whole() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    let anew = HistorySlice {
        reset: true,
        ..slice(vec![line(0, Direction::Received, "x", 0)])
    };
    moved(&mut shell, page(None, anew));
    assert_eq!(drawn(&shell), [0]);
}

#[test]
fn an_answer_for_another_chat_opening_or_message_is_dropped() {
    let mut shell = open();
    let place = conversation(&shell).end_place().expect("an end mark");
    for other in [
        EndPlace {
            with: key(2),
            ..place
        },
        EndPlace {
            opening: place.opening + 1,
            ..place
        },
        EndPlace { at: at(6), ..place },
        EndPlace {
            press: place.press + 1,
            ..place
        },
        EndPlace {
            release: place.release + 1,
            ..place
        },
    ] {
        let event = ShellEvent::End {
            place: other,
            in_view: false,
        };
        assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
    }
    let event = ShellEvent::End {
        place,
        in_view: false,
    };
    assert_eq!(refused(&mut listed(), event), Refusal::Unexpected);
}

#[test]
fn a_chat_opened_again_is_another_opening_and_draws_every_message() {
    let mut shell = open();
    let first = conversation(&shell).opening;
    end(&mut shell, false);
    let shell = chatting(shell, 2, slice(Vec::new()));
    let mut shell = chatting(shell, 1, slice(vec![line(7, Direction::Received, "x", 7)]));
    assert_ne!(conversation(&shell).opening, first);
    receives(&mut shell, 8);
    assert_eq!(drawn(&shell), [7, 8]);
}

#[test]
fn a_chat_with_no_stored_message_has_no_end_mark() {
    let shell = chatting(listed(), 1, slice(Vec::new()));
    assert_eq!(conversation(&shell).end_place(), None);
}

/// A chat with a message of three pieces at place 5 and a short one after it.
fn with_a_long_message() -> Shell {
    let long = vec!["a line"; LINES_PER_PIECE * 3].join("\n");
    chatting(
        listed(),
        1,
        slice(vec![
            line(5, Direction::Received, &long, 5),
            line(6, Direction::Received, "short", 6),
        ]),
    )
}

/// "Show more of it" under the long message.
fn show_more(shell: &mut Shell) {
    let long = MessageKey::Stored(row(5));
    let effect = moved(shell, ShellEvent::User(UserEvent::MorePressed(long)));
    assert_eq!(effect, ShellEffect::None);
}

#[test]
fn after_show_more_at_the_end_the_view_does_not_follow_until_the_end_is_seen_again() {
    let mut shell = with_a_long_message();
    end(&mut shell, true);
    let before = conversation(&shell).end_place().expect("an end mark");
    show_more(&mut shell);
    assert!(conversation(&shell).hold().is_some());
    // The mark of this press has not answered yet, and the one before says
    // nothing now.
    let late = ShellEvent::End {
        place: before,
        in_view: true,
    };
    assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
    receives(&mut shell, 7);
    assert_eq!(drawn(&shell), [5, 6]);
    end(&mut shell, false);
    assert!(conversation(&shell).hold().is_none(), "one answer frees it");
    receives(&mut shell, 8);
    assert_eq!(drawn(&shell), [5, 6]);
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
}

#[test]
fn a_press_before_the_mark_of_a_new_message_answered_makes_the_next_one_wait() {
    let mut shell = with_a_long_message();
    end(&mut shell, true);
    receives(&mut shell, 7);
    show_more(&mut shell);
    receives(&mut shell, 8);
    assert_eq!(drawn(&shell), [5, 6, 7]);
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [5, 6, 7, 8]);
}

#[test]
fn a_press_whose_piece_leaves_the_end_in_view_frees_the_view() {
    let mut shell = with_a_long_message();
    end(&mut shell, true);
    show_more(&mut shell);
    end(&mut shell, true);
    assert!(conversation(&shell).hold().is_none());
    receives(&mut shell, 7);
    assert_eq!(drawn(&shell), [5, 6, 7]);
}

#[test]
fn show_more_away_from_the_end_or_before_the_page_answered_holds_nothing() {
    for answer in [None, Some(false)] {
        let mut shell = with_a_long_message();
        if let Some(in_view) = answer {
            end(&mut shell, in_view);
        }
        show_more(&mut shell);
        assert!(conversation(&shell).hold().is_none(), "{answer:?}");
    }
}

#[test]
fn messages_that_waited_go_under_the_text_in_view_and_the_end_counts_as_out_of_view() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    receives(&mut shell, 9);
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9]);
    assert!(conversation(&shell).hold().is_some());
    receives(&mut shell, 10);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9], "the end was not seen again");
    end(&mut shell, false);
    assert!(conversation(&shell).hold().is_none());
    receives(&mut shell, 11);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9]);
    end(&mut shell, true);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9, 10, 11]);
}

#[test]
fn a_message_that_waited_and_fits_frees_the_view_when_its_mark_says_yes() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    end(&mut shell, true);
    assert!(conversation(&shell).hold().is_some());
    end(&mut shell, true);
    assert!(conversation(&shell).hold().is_none());
    receives(&mut shell, 9);
    assert_eq!(drawn(&shell), [5, 6, 7, 8, 9]);
}

#[test]
fn messages_of_the_session_that_waited_are_drawn_with_a_new_end_mark() {
    // They move no place of the history, so the mark would stay the same
    // element and answer nothing: the page tells of a mark when it is new, or
    // when it comes and goes.
    let mut shell = open();
    end(&mut shell, false);
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("not stored".to_owned()),
        }),
    );
    let before = conversation(&shell).end_place();
    end(&mut shell, true);
    assert_ne!(conversation(&shell).end_place(), before);
    assert!(conversation(&shell).hold().is_some());
}

#[test]
fn an_end_that_comes_into_view_with_nothing_waiting_holds_nothing() {
    let mut shell = open();
    let before = conversation(&shell).end_place();
    end(&mut shell, false);
    end(&mut shell, true);
    assert!(conversation(&shell).hold().is_none());
    assert_eq!(conversation(&shell).end_place(), before);
}

/// What the hold says of the stored messages that are drawn, oldest first.
fn growths(shell: &Shell) -> Vec<Growth> {
    let chat = conversation(shell);
    let hold = chat.hold().expect("a hold");
    shell
        .drawn(chat)
        .iter()
        .map(|one| hold.growth(MessageKey::Stored(one.line.row), Some(one.line.at)))
        .collect()
}

#[test]
fn a_hold_knows_the_messages_that_waited_from_the_ones_that_were_there() {
    let mut shell = open();
    end(&mut shell, false);
    receives(&mut shell, 8);
    receives(&mut shell, 9);
    end(&mut shell, true);
    let (old, new) = (Growth::None, Growth::Whole);
    assert_eq!(growths(&shell), [old, old, old, new, new]);
}

#[test]
fn a_hold_keeps_what_each_message_had_when_it_began() {
    // Presses that come before the page answers for the first one, and another
    // press between them.
    let long = vec!["a line"; LINES_PER_PIECE * 4].join("\n");
    let received = |place| line(place, Direction::Received, &long, place);
    let mut shell = chatting(listed(), 1, slice(vec![received(5), received(6)]));
    let press = |shell: &mut Shell, place| {
        let message = MessageKey::Stored(row(place));
        moved(shell, ShellEvent::User(UserEvent::MorePressed(message)));
    };
    press(&mut shell, 5);
    end(&mut shell, true);
    press(&mut shell, 5);
    press(&mut shell, 5);
    moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    let before = |before| Growth::Pieces { before };
    assert_eq!(growths(&shell), [before(2), Growth::None]);
    press(&mut shell, 6);
    assert_eq!(growths(&shell), [before(2), before(1)]);
    end(&mut shell, false);
    assert_eq!(conversation(&shell).hold(), None, "one answer frees it");
}

#[test]
fn an_answer_of_before_the_history_was_numbered_anew_is_dropped() {
    for released in [true, false] {
        let mut shell = open();
        end(&mut shell, !released);
        if released {
            receives(&mut shell, 8);
        }
        let before = conversation(&shell).end_place().expect("an end mark");
        if released {
            end(&mut shell, true);
        }
        let anew = HistorySlice {
            reset: true,
            ..slice(vec![line(7, Direction::Received, "x", 0)])
        };
        moved(&mut shell, page(None, anew));
        assert_ne!(conversation(&shell).end_place(), Some(before));
        let late = ShellEvent::End {
            place: before,
            in_view: false,
        };
        assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
    }
}
