// SPDX-License-Identifier: AGPL-3.0-only
//! The chats of the side column: what a row says of its newest message, and
//! what the list does after a message.

use std::collections::VecDeque;

use pigeon_platform::utc_offset::UtcOffset;

use super::{
    CLOCK_MS, NOW_MS, Run, held, open, open_with, open_with_two, said_clock, said_day, say,
};
use crate::components::icon::IconName;
use crate::model::shell::{Conversation, Pending, SendTicket, Shell, TextOf};
use crate::port::chat::{
    ChatEvent, ChatPage, ChatRowLine, ContactsCursor, Delivery, Direction, EndedWhy, ListFault,
    MessageText, Rest,
};
use crate::port::doubles::chat::{ChatCall, ChatScript, chat_row, contact, key, me, row};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{ShellControl, row_form};
use crate::test_probes::{assert_name_shows_text, catalogue, declarations, escaped, rule_body};
use crate::text::shell::{chat, side};
use crate::text::{Key, Language, NoArgs};

/// The milliseconds of one hour.
const HOUR: u64 = 3_600_000;

/// The chat with Bruno, whose newest message, `text`, came an hour ago.
pub(super) fn heard(text: &str) -> ChatRowLine {
    chat_row(
        contact(2, "Bruno"),
        Direction::Received,
        text,
        NOW_MS - HOUR,
    )
}

/// The chat with Bruno, whose newest message is an own one in `state`.
pub(super) fn wrote(state: Delivery) -> ChatRowLine {
    let mut row = chat_row(
        contact(2, "Bruno"),
        Direction::Sent,
        "See you",
        NOW_MS - HOUR,
    );
    row.last.delivery = Some(state);
    row
}

/// The shell with the contacts Ada and Bruno and the chats `rows`.
pub(super) fn with_chats(rows: Vec<ChatRowLine>) -> Shell {
    let mut shell = open_with_two();
    shell.chats.rows = rows;
    shell
}

/// The row at `place` of the column of `html`.
pub(super) fn row_at(html: &str, place: usize) -> String {
    let open = format!("<form id=\"{}\"", row_form(place));
    let from = html
        .find(&open)
        .unwrap_or_else(|| panic!("no row {place}: {html}"));
    let row = &html[from..];
    let end = row.find("</form>").unwrap_or(row.len());
    row[..end].to_owned()
}

/// Every delivery state, with the short words, the icon and the class of its
/// row.
pub(super) fn every_delivery() -> Vec<(Delivery, Key<NoArgs>, IconName, &'static str)> {
    let quiet = "chat-row-state";
    vec![
        (
            Delivery::Waiting,
            chat::WAITING_SHORT,
            IconName::Clock,
            quiet,
        ),
        (
            Delivery::Paused,
            chat::PAUSED_SHORT,
            IconName::Alert,
            "chat-row-state warn",
        ),
        (
            Delivery::Partly(Rest::Paused),
            chat::PARTLY_PAUSED_SHORT,
            IconName::Alert,
            "chat-row-state warn",
        ),
        (Delivery::Sent, chat::SENT, IconName::Check, quiet),
        (
            Delivery::Partly(Rest::Waiting),
            chat::PARTLY_WAITING_SHORT,
            IconName::Clock,
            quiet,
        ),
        (
            Delivery::Partly(Rest::NoAnswer),
            chat::PARTLY_NO_ANSWER_SHORT,
            IconName::Info,
            quiet,
        ),
        (
            Delivery::Partly(Rest::Lost),
            chat::PARTLY_LOST_SHORT,
            IconName::Alert,
            "chat-row-state warn",
        ),
        (
            Delivery::NoAnswer,
            chat::NO_ANSWER_SHORT,
            IconName::Info,
            quiet,
        ),
        (
            Delivery::NotKnown,
            chat::NOT_KNOWN_SHORT,
            IconName::Info,
            quiet,
        ),
        (
            Delivery::Unconfirmed(Some(EndedWhy::Expired)),
            chat::NO_ANSWER_SHORT,
            IconName::Alert,
            "chat-row-state warn",
        ),
        (
            Delivery::NotDelivered,
            chat::NOT_DELIVERED_SHORT,
            IconName::Alert,
            "chat-row-state failed",
        ),
    ]
}

/// The states of the column that only the chats bring.
pub(super) fn every_chat() -> Vec<(String, Shell)> {
    let mut states: Vec<(String, Shell)> = every_delivery()
        .into_iter()
        .map(|(state, ..)| (format!("chat {state:?}"), with_chats(vec![wrote(state)])))
        .collect();
    for days in [1, 2, 7, 365] {
        let mut old = heard("Hi");
        old.last.time_ms = NOW_MS - days * 24 * HOUR;
        states.push((format!("chat of {days} days ago"), with_chats(vec![old])));
    }
    let mut unread = open();
    unread.chats.fault = Some(ListFault::Store);
    states.push(("no chat and a fault".to_owned(), unread));
    let mut more = with_chats(vec![heard("Hi")]);
    more.chats.more = Some(ContactsCursor::new(1));
    more.chats.fault = Some(ListFault::Store);
    states.push(("more chats and a fault".to_owned(), more));
    states
}

#[test]
fn a_chat_shows_the_name_the_start_of_the_message_and_the_clock_of_today() {
    let html = Run::at(with_chats(vec![heard("Hi Sam")])).html();
    let row = row_at(&html, 0);
    assert!(
        row.ends_with(&format!(
            "<span class=\"chat-row-words\"><span class=\"chat-row-name\"><bdi>Bruno</bdi></span><span class=\"chat-row-last\"><span class=\"chat-row-preview\"><bdi>Hi Sam</bdi></span></span></span><span class=\"chat-row-end\"><span class=\"chat-row-time\">{}</span></span></button>",
            said_clock(NOW_MS - HOUR, UtcOffset::UTC)
        )),
        "{row}"
    );
    // Ada has no message: her row stands under the chat, with her name alone.
    let ada = row_at(&html, 1);
    assert!(
        ada.ends_with("<span class=\"chat-row-name\"><bdi>Ada</bdi></span></button>"),
        "{ada}"
    );
    assert!(!html.contains(&row_form(2)), "{html}");
}

/// The end of the row of a chat whose newest message came at `time_ms`, on a
/// device `offset` from UTC: what it says of the time.
fn time_said(time_ms: u64, offset: UtcOffset) -> String {
    let mut row = heard("Hi");
    row.last.time_ms = time_ms;
    let html = Run::at_in_zone(with_chats(vec![row]), offset).html();
    let row = row_at(&html, 0);
    let from = row.find("<span class=\"chat-row-time\">");
    row[from.expect("a time")..].to_owned()
}

/// What [`time_said`] gives for the short form `shown` of the day of
/// `time_ms`: a screen reader gets the full day in its place.
fn short(shown: &str, time_ms: u64, offset: UtcOffset) -> String {
    format!(
        "<span class=\"chat-row-time\"><span aria-hidden=\"true\">{shown}</span><span class=\"for-assistive\">{}</span></span></span></button>",
        said_day(time_ms, offset)
    )
}

#[test]
fn the_time_of_a_row_is_the_clock_the_word_or_the_short_day_in_the_local_time() {
    let whole = |said: &str| format!("<span class=\"chat-row-time\">{said}</span></span></button>");
    let ago = |hours: u64| NOW_MS - hours * HOUR;
    // It is Thursday, 18:30: at 00:30 it was today, and an hour before it was
    // yesterday.
    assert_eq!(time_said(ago(18), UtcOffset::UTC), whole("00:30"));
    assert_eq!(time_said(ago(19), UtcOffset::UTC), whole("Yesterday"));
    for (hours, shown) in [(48, "Tue"), (7 * 24, "5 Nov"), (365 * 24, "12 Nov 2025")] {
        assert_eq!(
            time_said(ago(hours), UtcOffset::UTC),
            short(shown, ago(hours), UtcOffset::UTC)
        );
    }
    // Six hours to the east it is 00:30 of the next day.
    let east = UtcOffset::from_seconds(6 * 3_600).expect("an offset");
    assert_eq!(time_said(NOW_MS, east), whole("00:30"));
    assert_eq!(time_said(ago(1), east), whole("Yesterday"));
}

#[test]
fn after_midnight_any_redraw_of_the_shell_says_the_new_day() {
    let mut run = Run::at(with_chats(vec![heard("Hi")]));
    let column = run.model().column();
    assert!(run.html().contains(">17:30</span>"), "{}", run.html());
    CLOCK_MS.set(NOW_MS + 6 * HOUR);
    // Home is open already: the press changes nothing the column shows.
    assert!(run.press(ShellControl::Home));
    assert_eq!(run.model().column(), column);
    let html = run.html();
    assert!(!html.contains(">17:30</span>"), "{html}");
    assert!(
        html.contains("<span class=\"chat-row-time\">Yesterday</span>"),
        "{html}"
    );
}

#[test]
fn an_own_message_shows_where_it_is_before_its_text_and_after_the_name() {
    for (state, words, icon, class) in every_delivery() {
        let html = Run::at(with_chats(vec![wrote(state)])).html();
        let row = row_at(&html, 0);
        let said = escaped(&say(words));
        // "Sent" is the icon alone; its word is for a screen reader.
        let words = if state == Delivery::Sent {
            format!("<span class=\"for-assistive\">{said}</span>")
        } else {
            format!("<span class=\"chat-row-state-words\">{said}</span>")
        };
        assert!(
            row.contains(&format!("<span class=\"{class}\"><svg")),
            "{state:?}: {row}"
        );
        assert!(row.contains(icon.path()), "{state:?}: {row}");
        let places = ["<bdi>Bruno</bdi>", &words, "<bdi>See you</bdi>"].map(|part| row.find(part));
        assert!(
            places.iter().all(Option::is_some) && places.is_sorted(),
            "{state:?}: {row}"
        );
        for live in ["aria-live", "role=\"status\"", "role=\"alert\""] {
            assert!(!row.contains(live), "{state:?}: {row}");
        }
    }
}

#[test]
fn a_message_that_was_not_sent_and_one_in_doubt_stand_apart_in_the_list() {
    let in_doubt = ChatRowLine {
        contact: contact(3, "Carla"),
        ..wrote(Delivery::Unconfirmed(None))
    };
    let rows = vec![wrote(Delivery::NotDelivered), in_doubt];
    for (language, not_sent, doubt) in [
        (Language::ENGLISH, "Couldn’t send", "No confirmation so far"),
        (
            Language::SPANISH,
            "No se pudo enviar",
            "Sin confirmación por ahora",
        ),
    ] {
        for previews in [true, false] {
            let shell = with_chats(rows.clone()).with_previews(previews);
            let html = Run::speaking(shell, language).html();
            let [first, second] = [0, 1].map(|place| row_at(&html, place));
            assert!(
                first.contains(not_sent) && !first.contains(doubt),
                "{first}"
            );
            assert!(
                second.contains(doubt) && !second.contains(not_sent),
                "{second}"
            );
        }
    }
}

#[test]
fn a_message_that_was_not_sent_stands_in_the_place_of_the_state_of_the_newest_one() {
    for previews in [true, false] {
        let mut shell = with_chats(vec![wrote(Delivery::Unconfirmed(None))]);
        let doubt = say(chat::NO_ANSWER_SHORT);
        // The control: alone the state shows.
        let alone = Run::at(shell.clone().with_previews(previews)).html();
        assert!(row_at(&alone, 0).contains(&doubt), "{alone}");
        shell.chats.unsent = vec![contact(2, "Bruno")];
        let html = Run::at(shell.with_previews(previews)).html();
        let row = row_at(&html, 0);
        assert!(row.contains(&say(chat::UNSENT_SHORT)), "{row}");
        assert!(!row.contains(&doubt), "{row}");
    }
}

#[test]
fn a_row_says_that_its_message_waits_while_a_send_of_unknown_place_runs() {
    let failed = Delivery::NotDelivered;
    let row_of = |known| {
        let mut shell = with_chats(vec![wrote(failed)]);
        shell.pending.entry(key(2)).or_default().push(Pending {
            ticket: SendTicket::new(0),
            of: TextOf::Unsent(row(700)),
            text: MessageText::new("See you".to_owned()),
            after: None,
            known,
            failed: None,
            doubt: false,
        });
        row_at(&Run::at(shell).html(), 0)
    };
    let row = row_of(false);
    assert!(row.contains(&say(chat::WAITING_SHORT)), "{row}");
    assert!(!row.contains(&say(chat::NOT_DELIVERED_SHORT)), "{row}");
    // The control: the message of the send is another one than that of the row.
    let row = row_of(true);
    assert!(row.contains(&say(chat::NOT_DELIVERED_SHORT)), "{row}");
}

#[test]
fn a_message_of_the_contact_shows_no_state() {
    let html = Run::at(with_chats(vec![heard("Hi")])).html();
    assert!(!html.contains("chat-row-state"), "{html}");
}

#[test]
fn a_preview_shows_a_payload_as_text() {
    assert_name_shows_text(|text| Run::at(with_chats(vec![heard(text)])).html());
}

#[test]
fn the_name_of_a_chat_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let row = chat_row(contact(2, text), Direction::Received, "Hi", NOW_MS);
        Run::at(with_chats(vec![row])).html()
    });
}

#[test]
fn a_preview_is_one_line_and_says_that_it_was_cut() {
    let mut row = heard("one\ntwo\r\nthree\u{2028}four");
    row.last.cut = true;
    let html = Run::at(with_chats(vec![row])).html();
    assert!(
        html.contains("<bdi>one two  three four</bdi>…</span>"),
        "{html}"
    );
}

#[test]
fn chats_that_could_not_be_read_say_so_and_their_rows_stay() {
    let mut shell = with_chats(vec![heard("Hi")]);
    shell.chats.fault = Some(ListFault::Store);
    let html = Run::at(shell).html();
    let said = format!(
        "<p class=\"side-fault\" role=\"note\">{}</p>",
        say(side::CHATS_FAULT)
    );
    assert!(html.contains(&said), "{html}");
    assert!(!html.contains(&say(side::CONTACTS_FAULT)), "{html}");
    assert!(html.contains("<bdi>Hi</bdi>"), "{html}");
}

#[test]
fn an_empty_list_says_that_there_is_no_chat_only_when_the_chats_were_read() {
    let html = Run::at(open()).html();
    assert!(html.contains(&say(side::NO_CHATS)), "{html}");
    assert!(!html.contains(&say(side::CHATS_FAULT)), "{html}");
    let mut shell = open();
    shell.chats.fault = Some(ListFault::Store);
    let html = Run::at(shell).html();
    assert!(!html.contains(&say(side::NO_CHATS)), "{html}");
    assert!(html.contains(&say(side::CHATS_FAULT)), "{html}");
}

#[test]
fn a_press_of_a_chat_and_of_a_contact_with_no_message_opens_its_conversation() {
    for (place, account) in [(0, key(2)), (1, key(1))] {
        let mut run = Run::at(with_chats(vec![heard("Hi")]));
        assert!(run.page.submit(&row_form(place), &[]));
        assert!(
            run.model()
                .chat()
                .is_some_and(|chat| chat.with() == account),
            "{place}: {:?}",
            run.model().main()
        );
        assert!(run.chat.calls().contains(&ChatCall::Page(account, None)));
    }
}

#[test]
fn a_received_message_brings_its_chat_to_the_top_of_the_page() {
    let ada = |text: &str| chat_row(contact(1, "Ada"), Direction::Received, text, NOW_MS);
    let script = ChatScript {
        events: VecDeque::from([ChatEvent::Received { from: key(1) }]),
        chats: Ok(ChatPage {
            rows: vec![ada("news"), heard("Hi")],
            ..ChatPage::default()
        }),
        ..held()
    };
    let start = with_chats(vec![heard("Hi")]);
    let mut run = Run::with(start, script, Some(Tier::SystemLogin));
    run.page.redraw();
    // The chats are read, and not the contacts.
    let calls = run.chat.calls();
    assert!(
        matches!(
            calls.as_slice(),
            [
                ChatCall::NextEvent,
                ChatCall::Chats(None, _),
                ChatCall::NextEvent
            ]
        ),
        "{calls:?}"
    );
    let html = run.html();
    assert!(row_at(&html, 0).contains("<bdi>news</bdi>"), "{html}");
    assert!(row_at(&html, 1).contains("<bdi>Hi</bdi>"), "{html}");
}

#[test]
fn show_more_reads_the_next_page_of_the_chats_and_then_shows_the_other_contacts() {
    let mut start = with_chats(vec![heard("Hi")]);
    let cursor = ContactsCursor::new(4);
    start.chats.more = Some(cursor);
    let script = ChatScript {
        chats: Ok(ChatPage {
            rows: vec![chat_row(
                contact(3, "Chen"),
                Direction::Received,
                "older",
                NOW_MS - 2 * HOUR,
            )],
            ..ChatPage::default()
        }),
        ..held()
    };
    let mut run = Run::with(start, script, Some(Tier::SystemLogin));
    assert!(!run.html().contains("<bdi>Ada</bdi>"), "{}", run.html());
    assert!(run.press(ShellControl::MoreContacts));
    assert!(
        run.chat.calls().contains(&ChatCall::Chats(Some(cursor), 0)),
        "{:?}",
        run.chat.calls()
    );
    let html = run.html();
    for (place, name) in ["Bruno", "Chen", "Ada"].into_iter().enumerate() {
        let shown = format!("<bdi>{name}</bdi>");
        assert!(row_at(&html, place).contains(&shown), "{name}: {html}");
    }
    assert!(!html.contains(&say(side::SHOW_MORE_CONTACTS)), "{html}");
}

#[test]
fn the_text_of_a_message_is_in_no_debug_print_of_the_shell() {
    let mut shell = with_chats(vec![heard("a planted secret")]);
    shell.chats.rows[0].last.preview = MessageText::new("another planted secret".to_owned());
    assert!(!format!("{shell:?}").contains("planted"), "{shell:?}");
}

#[test]
fn two_contacts_with_the_same_username_are_two_rows() {
    let mut run = Run::at(open_with(
        me("Sam", "sam"),
        vec![contact(1, "ana"), contact(2, "ana")],
        0,
    ));
    let html = run.html();
    for place in 0..2 {
        let row = row_at(&html, place);
        assert!(row.contains("<bdi>ana</bdi>"), "{row}");
    }
    // The row says which account opens, and never the username.
    assert!(run.page.submit(&row_form(1), &[]));
    assert_eq!(run.model().chat().map(Conversation::with), Some(key(2)));
}

#[test]
fn a_state_with_long_words_leaves_room_for_the_message() {
    let state = Delivery::Partly(Rest::Lost);
    let html = Run::in_language(
        with_chats(vec![wrote(state)]),
        held(),
        Some(Tier::SystemLogin),
        UtcOffset::UTC,
        catalogue().0,
        Language::SPANISH,
    )
    .html();
    let row = row_at(&html, 0);
    let words = row.find(">Puede que no llegara a todos los sitios</span>");
    let message = row.find("<bdi>See you</bdi>");
    assert!(words.is_some() && words < message, "{row}");
    // The column has one width at every size of the window. A message that
    // would get less than its basis beside the words goes under them.
    let sheet = include_str!("../../../../assets/app.css");
    let held = |place: &str, wanted: &str| {
        let rule = rule_body(sheet, place).unwrap_or_default();
        assert!(
            declarations(&rule).contains(&wanted.to_owned()),
            "{place}: {rule}"
        );
    };
    held(".side", "flex: none");
    held(".side", "width: 304px");
    // In a very low window it scrolls as a whole, and the list keeps its rows.
    held(".side-list", "flex: none");
    held(".side-list", "overflow: visible");
    held(".chat-row-last", "flex-wrap: wrap");
    held(".chat-row-preview", "flex: 1 1 96px");
}
