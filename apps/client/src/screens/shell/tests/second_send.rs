// SPDX-License-Identifier: AGPL-3.0-only
//! A message that no device is known to have, in a page: its button, what it says
//! of a second one, and the line under the newest message that waits.

use std::fmt::Write as _;

use super::conversation::{ada, chatting, own_messages, read_page};
use super::{Run, say};
use crate::model::shell::Shell;
use crate::port::chat::{
    AddedBy, Delivery, EndedWhy, HasWritten, HistorySlice, MessageText, Trust, UnsentText,
    UnsentTexts,
};
use crate::port::doubles::chat::{
    ChatCall, at, key, known_as, own_line, row, sent_at, slice, told,
};
use crate::screens::shell::handlers::{delete_unsent_form, retry_form, retry_unsent_form};
use crate::test_probes::escaped;
use crate::text::Language;
use crate::text::shell::chat;

/// A message no device is known to have.
const FAILED: Delivery = Delivery::NotDelivered;

/// The chat with Ada with an own message "hola" in each of `states`, and as many
/// that were not sent as `left`.
fn same_text(states: &[Delivery], left: u64) -> Shell {
    let lines = (0..).zip(states);
    let lines = lines.map(|(place, state)| own_line(place, "hola", told(1, *state)));
    let texts = (10..10 + left).map(|place| UnsentText {
        row: row(place),
        text: MessageText::new("hola".to_owned()),
    });
    let unsent = UnsentTexts {
        texts: texts.collect(),
        unreadable: 0,
    };
    let page = HistorySlice {
        unsent: Some(unsent),
        ..slice(lines.collect())
    };
    chatting(ada(Trust::NotVerified), read_page(page))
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
fn a_message_that_may_be_lost_says_that_nobody_confirmed_it_and_never_not_delivered() {
    // What stands under a message nobody confirmed, first the state and last what
    // a second send does; why the app gave it up, between the two when it is
    // known; and what stands under a message that no node ever had.
    let said = [
        (
            Language::ENGLISH,
            [
                "No confirmation so far. This person may have it.",
                "If you send it again, it may arrive twice.",
            ],
            "It waited too long.",
            "Not delivered. This person may not have it.",
        ),
        (
            Language::SPANISH,
            [
                "Sin confirmación por ahora. Puede que esta persona lo tenga.",
                "Si lo envías otra vez, puede que llegue dos veces.",
            ],
            "Esperó demasiado.",
            "No entregado. Puede que esta persona no lo tenga.",
        ),
    ];
    for (language, unconfirmed, expired, not_delivered) in said {
        let [state_line, twice] = unconfirmed;
        for (why, below) in [
            (None, vec![twice]),
            (Some(EndedWhy::Expired), vec![expired, twice]),
        ] {
            let state = Delivery::Unconfirmed(why);
            let shell = own_messages(ada(Trust::NotVerified), &[state]);
            let run = Run::speaking(shell, language);
            let html = run.html();
            let mut drawn = format!("<p class=\"delivery-line\">{state_line}</p>");
            for line in below {
                write!(drawn, "<p class=\"delivery-why\">{line}</p>").unwrap();
            }
            assert!(html.contains(&format!("{drawn}</div>")), "{drawn}: {html}");
            assert!(html.contains("class=\"delivery warn\""), "{html}");
            assert!(!html.contains(not_delivered), "{html}");
            assert!(run.page.shows_id(&retry_form(at(0))), "{html}");
        }
        let shell = own_messages(ada(Trust::NotVerified), &[Delivery::NotDelivered]);
        let html = Run::speaking(shell, language).html();
        assert_eq!(html.matches(not_delivered).count(), 1, "{html}");
        assert!(html.contains("class=\"delivery failed\""), "{html}");
        for line in unconfirmed {
            assert!(!html.contains(line), "{line}: {html}");
        }
    }
}

#[test]
fn the_older_of_two_equal_messages_says_that_its_text_is_below() {
    let below = escaped(&say(chat::SAME_TEXT_BELOW));
    for lost in [FAILED, Delivery::Unconfirmed(None), Delivery::NoAnswer] {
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
