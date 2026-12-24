// SPDX-License-Identifier: AGPL-3.0-only
//! New messages in the page: the number of a row, the line over the first new
//! message, the button over the end of the chat, and what the region says of a
//! message that comes.

use dioxus::core::Mutation;

use super::conversation::{ada, chatting, read};
use super::stream::region;
use super::{Run, held, say, sheet};
use crate::components::icon::IconName;
use crate::model::shell::{
    Main, PortAnswer, SPOKEN_EVERY, SendTicket, Shell, ShellEvent, UserEvent,
};
use crate::port::chat::{
    ChatEvent, ChatPage, ChatRowLine, ContactLine, ContactName, Direction, HistoryFault, Line,
    MessageText, NotSavedWhy, ShownFault, Trust,
};
use crate::port::doubles::chat::{
    ChatCall, ChatScript, Waits, chat_row, contact, key, line, row, slice,
};
use crate::screens::shell::handlers::{FieldForm, ShellControl};
use crate::test_probes::{PAYLOADS, catalogue, declarations, escaped, rule_body, visible};
use crate::text::arguments::Counted;
use crate::text::shell::chat as text;
use crate::text::{Key, Language, Texts};

/// Messages of Ada at the places from `first` to `last`, stored on one day.
fn lines(first: u64, last: u64) -> Vec<Line> {
    (first..=last)
        .map(|place| {
            let text = format!("m{place}.");
            line(place, Direction::Received, &text, 1_000 + place)
        })
        .collect()
}

/// The chat of the list with the contact of `byte`, whose newest message is the
/// one of [`lines`] at `last`, with `unread` new ones.
fn listed(byte: u8, name: &str, unread: u64, last: u64) -> ChatRowLine {
    let (text, time_ms) = (format!("m{last}."), 1_000 + last);
    ChatRowLine {
        unread,
        ..chat_row(contact(byte, name), Direction::Received, &text, time_ms)
    }
}

/// The chat with Ada, open and read with the messages up to place 3, with
/// `unread` new messages in the list.
fn open(unread: u64) -> Shell {
    let mut shell = chatting(ada(Trust::NotVerified), read(lines(1, 3)));
    shell.chats.rows = vec![listed(1, "Ada", unread, 3)];
    shell
}

/// The answer of the page of the messages from `first` to `last`.
fn page(first: u64, last: u64) -> ShellEvent {
    ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(lines(first, last))),
    })
}

/// The chat with Ada opened by a press, with `unread` new messages, and its page
/// from `first` to `last` just read.
fn opened(unread: u64, first: u64, last: u64) -> Shell {
    let mut shell = super::open_with_two();
    shell.chats.rows = vec![listed(1, "Ada", unread, last)];
    for event in [
        ShellEvent::User(UserEvent::ChatPressed(key(1))),
        page(first, last),
    ] {
        shell.apply(event);
    }
    shell
}

/// `shell` after the page said that the end of the chat is out of view.
fn away(mut shell: Shell) -> Shell {
    let Main::Conversation(chat) = &shell.main else {
        panic!("a conversation");
    };
    let place = chat.end_place().expect("an end mark");
    shell.apply(ShellEvent::End {
        place,
        in_view: false,
    });
    shell
}

/// `shell` after a message came to the open chat.
fn heard(mut shell: Shell) -> Shell {
    shell.apply(page(4, 4));
    shell
}

/// The states of a chat that this file is about, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut paused = away(open(2));
    paused.contacts.rows[0].trust = Trust::KeysChangedVerified;
    paused.chats.rows[0].contact.trust = Trust::KeysChangedVerified;
    vec![
        ("one new message", opened(1, 1, 3)),
        ("more new than the page holds", opened(80, 150, 199)),
        ("away from the end", away(open(0))),
        ("away from the end, two new", away(open(2))),
        ("away from the end, very many new", away(open(240))),
        ("away from the end, paused", paused),
        ("a message came", heard(open(0))),
    ]
    .into_iter()
    .map(|(name, shell)| (name.to_owned(), shell))
    .collect()
}

/// The two languages of the client.
const LANGUAGES: [Language; 2] = [Language::ENGLISH, Language::SPANISH];

fn words_of(language: Language) -> Texts {
    Texts::new(catalogue().0, language)
}

/// `key` with `count` in `language`, as the page draws it.
fn counted(key: Key<Counted>, count: u64, language: Language) -> String {
    escaped(words_of(language).words(key, &Counted { count }).as_str())
}

/// The row of the chat at `place`.
fn row_at(html: &str, place: usize) -> &str {
    let form = crate::screens::shell::handlers::row_form(place);
    let (_, row) = html
        .split_once(&format!("<form id=\"{form}\""))
        .unwrap_or_else(|| panic!("no row {place}: {html}"));
    row.split("</form>").next().unwrap_or_default()
}

#[test]
fn a_row_draws_the_number_up_to_99_and_a_cap_over_it_and_says_it_in_words() {
    for language in LANGUAGES {
        for (count, shown) in [
            (1, "1"),
            (3, "3"),
            (99, "99"),
            (100, "99+"),
            (u64::MAX, "99+"),
        ] {
            let mut shell = super::open_with_two();
            shell.chats.rows = vec![listed(1, "Ada", count, 3)];
            let html = Run::speaking(shell, language).html();
            let row = row_at(&html, 0);
            assert!(row.contains("class=\"chat-row new\""), "{row}");
            let badge = format!("<span class=\"chat-row-new\" aria-hidden=\"true\">{shown}</span>");
            assert_eq!(row.matches(&badge).count(), 1, "{row}");
            let said = if count > 99 {
                escaped(words_of(language).plain(text::NEW_MANY).as_str())
            } else {
                counted(text::NEW_COUNT, count, language)
            };
            // The name, then the number in words, then the message.
            let read = format!(
                "<bdi>Ada</bdi></span><span class=\"for-assistive\">{said}</span>\
                 <span class=\"chat-row-last\">"
            );
            assert!(row.contains(&read), "{read}: {row}");
        }
    }
}

#[test]
fn a_chat_with_nothing_new_draws_no_number_and_no_word_about_it() {
    let shell = |unread| {
        let mut shell = super::open_with_two();
        shell.chats.rows = vec![listed(1, "Ada", unread, 3)];
        shell
    };
    let html = Run::at(shell(0)).html();
    for absent in ["chat-row-new", "chat-row new", "New", "99+"] {
        assert!(!row_at(&html, 0).contains(absent), "{absent}: {html}");
    }
    // The same when the list cannot be read, whatever was read before.
    let mut fault = shell(7);
    fault.chats.fault = Some(crate::port::chat::ListFault::Store);
    assert!(!Run::at(fault).html().contains("chat-row-new"));
}

#[test]
fn no_text_about_new_messages_says_read_unread_or_seen() {
    for language in LANGUAGES {
        let words = words_of(language);
        let mut said = vec![
            words.plain(text::NEW_MANY).to_string(),
            words.plain(text::NEW_CAP).to_string(),
            words.plain(text::NEWEST).to_string(),
            words.plain(text::SPOKEN_NEW).to_string(),
        ];
        for count in [1, 2] {
            for key in [text::NEW_COUNT, text::NEW_LINE] {
                said.push(words.words(key, &Counted { count }).to_string());
            }
        }
        for one in said {
            let lower = one.to_lowercase();
            for refused in ["read", "seen", "leíd", "leer", "visto"] {
                assert!(!lower.contains(refused), "{one}");
            }
        }
    }
}

/// The line over the message `m{place}.` that says `words`, right before it.
fn line_over(place: u64, words: &str) -> (String, String) {
    (
        format!(
            "<div class=\"chat-new\"><p class=\"chat-new-label\">{words}</p></div>\
             <article class=\"message\">"
        ),
        format!("m{place}."),
    )
}

/// Checks that `html` has the one line `words`, over the message at `place`.
#[track_caller]
fn assert_line(html: &str, place: u64, words: &str) {
    let (line, first) = line_over(place, words);
    assert_eq!(html.matches("class=\"chat-new\"").count(), 1, "{html}");
    let (_, under) = html.split_once(&line).unwrap_or_else(|| panic!("{html}"));
    let message = under.split("</article>").next().unwrap_or_default();
    assert!(message.contains(&first), "{message}");
}

#[test]
fn the_line_stands_over_the_first_new_message_with_a_form_for_one_and_for_more() {
    for language in LANGUAGES {
        for (unread, over) in [(1, 9), (3, 7)] {
            let html = Run::speaking(opened(unread, 1, 9), language).html();
            assert_line(&html, over, &counted(text::NEW_LINE, unread, language));
        }
    }
}

#[test]
fn with_more_new_messages_than_the_page_holds_the_line_says_how_many() {
    for language in LANGUAGES {
        let html = Run::speaking(opened(80, 150, 199), language).html();
        assert_line(&html, 150, &counted(text::NEW_COUNT, 80, language));
        let many = escaped(words_of(language).plain(text::NEW_MANY).as_str());
        let html = Run::speaking(opened(140, 150, 199), language).html();
        assert_line(&html, 150, &many);
    }
}

#[test]
fn a_chat_with_nothing_new_has_no_line() {
    assert!(!Run::at(opened(0, 1, 9)).html().contains("chat-new"));
}

/// The button over the end of the chat in `html`, from its start to the end of
/// its frame.
fn way_back(html: &str) -> Option<&str> {
    let (_, after) = html.split_once("<div class=\"way-back\">")?;
    after.split("</div>").next()
}

#[test]
fn the_button_over_the_end_stands_between_the_messages_and_the_message_box() {
    let html = Run::at(away(open(0))).html();
    let button = way_back(&html).expect("the button");
    assert!(button.contains(&say(text::NEWEST)), "{button}");
    assert!(button.contains(IconName::Down.path()), "{button}");
    assert!(!button.contains("aria-describedby"), "{button}");
    let find = |one: &str| html.find(one).unwrap_or_else(|| panic!("{one}: {html}"));
    let order = ["end-mark", "way-back", "composer-area"].map(find);
    assert!(order.is_sorted(), "{order:?}");
}

#[test]
fn the_button_is_not_there_before_the_page_spoke_nor_while_the_end_is_in_view() {
    let mut run = Run::at(open(0));
    assert_eq!(way_back(&run.html()), None);
    run.page.send_last_unnamed("visible", visible(true));
    run.page.redraw();
    assert_eq!(way_back(&run.html()), None);
    run.page.send_last_unnamed("visible", visible(false));
    run.page.redraw();
    assert!(way_back(&run.html()).is_some());
}

#[test]
fn the_button_says_the_number_of_the_list_and_where_it_leads_is_its_description() {
    for language in LANGUAGES {
        let newest = escaped(words_of(language).plain(text::NEWEST).as_str());
        for count in [1, 2, 99, 100] {
            let html = Run::speaking(away(open(count)), language).html();
            let button = way_back(&html).expect("the button");
            let said = if count > 99 {
                escaped(words_of(language).plain(text::NEW_MANY).as_str())
            } else {
                counted(text::NEW_COUNT, count, language)
            };
            assert!(button.contains(&format!(">{said}<svg")), "{button}");
            assert!(
                button.contains("aria-describedby=\"shell-newest-about\""),
                "{button}"
            );
            let about = format!("<span id=\"shell-newest-about\" hidden=true>{newest}</span>");
            assert!(button.contains(&about), "{button}");
        }
    }
}

/// How many elements of the open chat ask for the focus.
fn focused(html: &str) -> usize {
    let (_, chat) = html.split_once("class=\"chat-head\"").expect("the chat");
    chat.matches("autofocus=true").count()
}

/// How often `edits` made an element that is the scroll box.
fn boxes(edits: &[Mutation]) -> usize {
    let is_box = |edit: &&Mutation| format!("{edit:?}").contains("\"chat-stream\"");
    edits.iter().filter(is_box).count()
}

#[test]
fn a_press_on_the_button_draws_a_new_list_and_gives_the_message_box_the_focus() {
    let mut run = Run::at(away(open(2)));
    let composer = FieldForm::Message(key(1)).form();
    let before = run.page.element(composer);
    assert_eq!(focused(&run.html()), 0, "{}", run.html());
    let edits = run.apply(ShellEvent::User(UserEvent::NewestPressed));
    assert_eq!(boxes(&edits), 1, "{edits:?}");
    let html = run.html();
    assert_eq!(way_back(&html), None);
    let (_, form) = html.split_once("class=\"composer\"").expect("the box");
    let field = form.split("<button").next().unwrap_or_default();
    assert!(field.contains("autofocus=true"), "{field}");
    assert_eq!(focused(&html), 1, "{html}");
    // The box is the same element: what was typed in it stays.
    assert_eq!(run.page.element(composer), before);
    run.page.send_last_unnamed("visible", visible(true));
    run.page.redraw();
    assert_eq!(focused(&run.html()), 0, "{}", run.html());
}

#[test]
fn without_a_message_box_the_text_in_its_place_takes_the_focus() {
    let mut paused = away(open(0));
    paused.contacts.rows[0].trust = Trust::KeysChangedVerified;
    paused.chats.rows[0].contact.trust = Trust::KeysChangedVerified;
    let mut off = away(open(0));
    if let Main::Conversation(chat) = &mut off.main {
        chat.fault = Some(HistoryFault::Damaged);
    }
    for (shell, class) in [(paused, "hold-words"), (off, "composer off")] {
        let mut run = Run::at(shell);
        assert!(run.press(ShellControl::Newest));
        run.page.redraw();
        let html = run.html();
        let (_, place) = html
            .split_once(&format!("<div class=\"{class}\""))
            .unwrap_or_else(|| panic!("{class}: {html}"));
        let tag = place.split('>').next().unwrap_or_default();
        assert!(tag.contains("tabindex=\"-1\""), "{tag}");
        assert!(tag.contains("autofocus=true"), "{tag}");
        assert_eq!(focused(&html), 1, "{html}");
    }
}

#[test]
fn a_send_from_the_middle_of_the_chat_draws_a_new_list_and_a_message_that_comes_does_not() {
    let mut run = Run::at(away(open(0)));
    let edits = run.apply(page(4, 4));
    assert_eq!(boxes(&edits), 0, "{edits:?}");
    assert!(!run.html().contains("m4."), "it waits");
    let edits = run.apply(ShellEvent::User(UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("hola".to_owned()),
    }));
    assert_eq!(boxes(&edits), 0, "{edits:?}");
    let edits = run.apply(ShellEvent::Port(PortAnswer::TextStored {
        to: key(1),
        ticket: SendTicket::new(0),
        answer: Ok(row(700)),
    }));
    assert_eq!(boxes(&edits), 1, "{edits:?}");
    assert!(run.html().contains("m4.") && run.html().contains("hola"));
}

#[test]
fn the_end_mark_in_view_marks_the_chat_once_through_the_port_and_the_number_goes() {
    let script = ChatScript {
        waits: Waits::Shown,
        chats: Ok(ChatPage {
            rows: vec![listed(1, "Ada", 0, 3)],
            ..ChatPage::default()
        }),
        ..held()
    };
    let mut run = Run::with(open(2), script, None);
    let marks = |run: &Run| {
        let calls = run.chat.calls();
        let is_mark = |call: &&ChatCall| matches!(call, ChatCall::MarkShown(..));
        calls.iter().filter(is_mark).cloned().collect::<Vec<_>>()
    };
    run.page.send_last_unnamed("visible", visible(false));
    run.page.redraw();
    assert_eq!(marks(&run), []);
    assert!(run.html().contains("chat-row-new"));
    run.page.send_last_unnamed("visible", visible(true));
    run.page.redraw();
    assert_eq!(marks(&run), [ChatCall::MarkShown(key(1), row(3))]);
    assert!(!run.html().contains("chat-row-new"), "it has not answered");
    run.chat.end_the_mark(Ok(()));
    run.page.redraw();
    assert!(!run.html().contains("chat-row-new"), "{}", run.html());
    assert_eq!(marks(&run).len(), 1);
}

#[test]
fn a_mark_that_did_not_work_shows_the_number_again_and_no_notice() {
    let script = ChatScript {
        shown: Err(ShownFault::Unclassified),
        ..held()
    };
    let mut run = Run::with(open(2), script, None);
    let before = run.html();
    run.page.send_last_unnamed("visible", visible(true));
    run.page.redraw();
    assert_eq!(run.html(), before);
}

/// Lets the page do what it does when nothing has to be drawn: the wait of the
/// spoken text starts then, and goes on when its time is over.
fn idle(run: &mut Run) {
    for _ in 0..3 {
        run.page.change(|| {});
    }
}

/// The text of the region about a message that came.
fn spoken_new(language: Language) -> String {
    let words = words_of(language).plain(text::SPOKEN_NEW).to_string();
    format!("<p>{}</p>", escaped(&words))
}

#[test]
fn a_message_that_comes_is_spoken_of_at_most_once_in_the_time_the_port_waits() {
    for language in LANGUAGES {
        let mut run = Run::speaking(open(0), language);
        assert_eq!(region(&run.html()), "");
        run.apply(page(4, 4));
        idle(&mut run);
        assert_eq!(region(&run.html()), spoken_new(language));
        let pauses = |run: &Run| {
            let calls = run.chat.calls();
            let is_pause = |call: &&ChatCall| **call == ChatCall::Pause(SPOKEN_EVERY);
            calls.iter().filter(is_pause).count()
        };
        assert_eq!(pauses(&run), 1);
        let edits = run.apply(page(5, 5));
        let makes_it = |edits: &[Mutation]| {
            let words = words_of(language).plain(text::SPOKEN_NEW).to_string();
            edits.iter().any(
                |edit| matches!(edit, Mutation::CreateTextNode { value, .. } if *value == words),
            )
        };
        assert!(!makes_it(&edits), "{edits:?}");
        run.chat.end_the_pause();
        idle(&mut run);
        assert_eq!(region(&run.html()), spoken_new(language));
        assert_eq!(pauses(&run), 2, "it was said again, so a new time runs");
        run.chat.end_the_pause();
        idle(&mut run);
        assert_eq!(pauses(&run), 2, "nothing came");
        let edits = run.apply(page(6, 6));
        assert!(makes_it(&edits), "a new element: {edits:?}");
    }
}

#[test]
fn a_dialog_over_the_chat_takes_the_spoken_text_and_it_does_not_come_back() {
    let mut run = Run::at(heard(open(0)));
    assert_eq!(region(&run.html()), spoken_new(Language::ENGLISH));
    assert!(run.press(ShellControl::NewMessage));
    run.page.redraw();
    assert_eq!(region(&run.html()), "");
    assert!(run.press(ShellControl::CloseAdd));
    run.page.redraw();
    assert_eq!(region(&run.html()), "");
}

#[test]
fn the_region_is_the_same_whatever_the_contact_is_called_and_wrote() {
    let after = |name: &str, words: &str| {
        let named = ContactLine {
            name: ContactName::chosen(name.to_owned()),
            ..contact(1, "x")
        };
        let mut shell = chatting(named, read(lines(1, 3)));
        shell.apply(ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new(words.to_owned()),
        }));
        region(&Run::at(shell).html()).to_owned()
    };
    let plain = after("Ada", "hola");
    assert_eq!(plain, spoken_new(Language::ENGLISH));
    for payload in PAYLOADS {
        assert_eq!(after(payload, payload), plain, "{payload}");
    }
}

#[test]
fn the_sheet_draws_the_number_the_line_and_the_button_as_designed() {
    let sheet = sheet();
    for (selector, rule) in [
        (".chat-row-new", "height: 20px"),
        (".chat-row-new", "background: var(--orange)"),
        (".chat-row-new", "color: var(--text-on-orange)"),
        (".chat-row.new .chat-row-preview", "color: var(--text-1)"),
        (".chat-new-label", "background: var(--orange)"),
        (
            ".chat-new::before, .chat-new::after",
            "background: var(--orange)",
        ),
        // It takes no room, so no message moves when it comes and goes.
        (".way-back", "height: 0"),
        (".way-back-button", "position: absolute"),
        (".way-back-button", "min-height: 40px"),
        (".way-back-button.new", "background: var(--orange)"),
    ] {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        assert!(
            declarations(&body).iter().any(|one| one == rule),
            "{selector}: {body}"
        );
    }
}
