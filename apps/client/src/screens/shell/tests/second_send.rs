// SPDX-License-Identifier: AGPL-3.0-only
//! A message that no device is known to have, in a page: its button, what it says
//! of a second one, and the line under the newest message that waits.

use super::conversation::{ada, chatting, own_messages, read};
use super::{Run, say};
use crate::model::shell::Shell;
use crate::port::chat::{
    AddedBy, Delivery, HasWritten, MessageText, Trust, UnsentText, UnsentTexts,
};
use crate::port::doubles::chat::{ChatCall, at, key, known_as, own_line, row, sent_at, told};
use crate::screens::shell::handlers::{delete_unsent_form, retry_form, retry_unsent_form};
use crate::test_probes::escaped;
use crate::text::shell::chat;

/// A message no device is known to have.
const FAILED: Delivery = Delivery::NotDelivered(None);

/// The chat with Ada with an own message "hola" in each of `states`, and as many
/// that were not sent as `left`.
fn same_text(states: &[Delivery], left: u64) -> Shell {
    let lines = (0..).zip(states);
    let lines = lines.map(|(place, state)| own_line(place, "hola", told(1, *state)));
    let mut chat = read(lines.collect());
    let texts = (10..10 + left).map(|place| UnsentText {
        row: row(place),
        text: MessageText::new("hola".to_owned()),
    });
    chat.unsent = UnsentTexts {
        texts: texts.collect(),
        unreadable: 0,
    };
    chatting(ada(Trust::NotVerified), chat)
}

#[test]
fn a_message_nobody_confirmed_offers_the_button_and_says_that_it_may_arrive_twice() {
    let twice = escaped(&say(chat::PARTLY_LOST_MORE));
    let mut run = Run::at(own_messages(ada(Trust::NotVerified), &[Delivery::NoAnswer]));
    let html = run.html();
    assert!(html.contains(&escaped(&say(chat::NO_ANSWER))), "{html}");
    assert!(html.contains(&twice), "{html}");
    assert!(html.contains("class=\"delivery\""), "{html}");
    run.chat
        .rewrite(|script| script.send = Ok(sent_at(1, "first")));
    assert!(run.page.submit(&retry_form(at(0)), &[]));
    let again = ChatCall::SendAgain(key(1), MessageText::new("first".to_owned()));
    assert!(run.chat.calls().contains(&again), "{:?}", run.chat.calls());
    // Sending is paused: no button, and no word of a second one.
    let paused = own_messages(ada(Trust::KeysChangedVerified), &[Delivery::NoAnswer]);
    let run = Run::at(paused);
    assert!(!run.page.shows_id(&retry_form(at(0))), "{}", run.html());
    assert!(!run.html().contains(&twice), "{}", run.html());
}

#[test]
fn the_older_of_two_equal_messages_says_that_its_text_is_below() {
    let below = escaped(&say(chat::SAME_TEXT_BELOW));
    for lost in [FAILED, Delivery::NoAnswer] {
        let run = Run::at(same_text(&[lost, lost], 0));
        let html = run.html();
        assert_eq!(html.matches(&below).count(), 1, "{html}");
        assert!(!run.page.shows_id(&retry_form(at(0))), "{html}");
        assert!(run.page.shows_id(&retry_form(at(1))), "{html}");
        // The line of the state is still there, under each of the two.
        let state = if lost == FAILED {
            chat::NOT_DELIVERED
        } else {
            chat::NO_ANSWER
        };
        assert_eq!(html.matches(&escaped(&say(state))).count(), 2, "{html}");
        // The second one was not sent: it has the two buttons, the first none.
        let run = Run::at(same_text(&[lost], 1));
        let html = run.html();
        assert_eq!(html.matches(&below).count(), 1, "{html}");
        assert!(!run.page.shows_id(&retry_form(at(0))), "{html}");
        assert!(run.page.shows_id(&retry_unsent_form(0)), "{html}");
        assert!(run.page.shows_id(&delete_unsent_form(0)), "{html}");
    }
    // Neither was sent: each has its buttons, and no line.
    let run = Run::at(same_text(&[], 2));
    let html = run.html();
    assert!(!html.contains(&below), "{html}");
    for place in [0, 1] {
        assert!(run.page.shows_id(&retry_unsent_form(place)), "{html}");
        assert!(run.page.shows_id(&delete_unsent_form(place)), "{html}");
    }
}

#[test]
fn the_newest_waiting_message_alone_says_that_a_few_can_go_out() {
    let few = escaped(&say(chat::WAITING_ANSWER));
    let shell = |written| {
        let row = known_as(1, "Ada", AddedBy::Username, written);
        own_messages(row, &[Delivery::Waiting; 3])
    };
    let html = Run::at(shell(HasWritten::NoneStored)).html();
    assert_eq!(html.matches(&few).count(), 1, "{html}");
    let waits = escaped(&say(chat::WAITING));
    assert_eq!(html.matches(&waits).count(), 3, "{html}");
    let place = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}: {html}"));
    assert!(place("third") < place(&few), "{html}");
    // Nothing is said to a screen reader that is not on the screen, and no part
    // of a message speaks by itself.
    let from = place("class=\"message own");
    let to = html.rfind("</article>").expect("the last message");
    let messages = &html[from..to];
    for hidden in [
        "aria-label=",
        "aria-describedby",
        "aria-live",
        "role=\"status\"",
    ] {
        assert!(!messages.contains(hidden), "{hidden}: {messages}");
    }
    let answered = Run::at(shell(HasWritten::Yes)).html();
    assert!(!answered.contains(&few), "{answered}");
    assert_eq!(answered.matches(&waits).count(), 3, "{answered}");
}
