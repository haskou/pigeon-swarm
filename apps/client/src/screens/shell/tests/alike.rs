// SPDX-License-Identifier: AGPL-3.0-only
//! What a page shows of two accounts with one name: the start of the number in
//! the list and in the head of a chat, a line over the composer, and the note
//! of each place where the person decides about one of them.

use super::add::flow;
use super::conversation::{ada, chatting, read};
use super::details::details;
use super::dialogs::after;
use super::requests::holding;
use super::stream::region;
use super::{Run, open_with, open_with_two, say, sheet};
use crate::model::shell::strings::{NAME_NOTES, SHARED_NAME};
use crate::model::shell::{
    AddPhase, AddStep, Check, Main, NoteSays, Number, Outcome, PortAnswer, Shell, ShellEvent,
    Texts, UserEvent, Way,
};
use crate::port::chat::{
    ChatEvent, ContactLine, ContactName, ContactsCursor, Direction, KnownNames, SearchText, Trust,
};
use crate::port::doubles::chat::{
    ChatCall, account_number, added, chat_row, contact, found, key, me, named, names_of, request,
    request_list, request_texts,
};
use crate::screens::shell::handlers::ShellControl;
use crate::test_probes::{declarations, escaped, has_rule_for, rule_body};
use crate::text::Language;
use crate::text::shell::name as text;

/// The names of `rows`, newer than those a page of a test starts with, with
/// "Ada" the request (11) and the account a search found (5).
fn known(rows: &[ContactLine]) -> KnownNames {
    let stranger = |byte| {
        let name = ContactName::chosen("Ada".to_owned());
        named(key(byte), &account_number(byte), &name)
    };
    KnownNames {
        version: 2,
        requests: vec![stranger(11)],
        found: vec![stranger(5)],
        ..(*names_of(rows)).clone()
    }
}

/// The news that the names are those of `rows`.
fn news(rows: &[ContactLine]) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::NamesChanged(known(rows).into()))
}

/// Ada, and another account of the name "ada".
fn two_adas() -> Vec<ContactLine> {
    vec![contact(1, "Ada"), contact(40, "ada")]
}

/// The start `groups` of a number as the page draws it.
fn drawn_mark(groups: &str) -> String {
    format!(
        "<span class=\"account-line\" aria-hidden=\"true\">Account <span class=\"request-number\">{groups}</span> …</span>"
    )
}

/// The part of `html` from `from` to the first `to` after it.
#[track_caller]
fn part<'a>(html: &'a str, from: &str, to: &str) -> &'a str {
    let (_, rest) = html
        .split_once(from)
        .unwrap_or_else(|| panic!("no {from}: {html}"));
    rest.split(to).next().unwrap_or_default()
}

/// The rows of the contacts in the side column.
fn rows_of(html: &str) -> Vec<&str> {
    let buttons = html.split("<button").skip(1);
    buttons
        .map(|button| button.split("</button>").next().unwrap_or_default())
        .filter(|button| button.contains("class=\"chat-row-name\""))
        .collect()
}

#[test]
fn both_rows_of_one_name_have_the_start_of_the_number_said_before_the_name() {
    let mut rows = two_adas();
    rows.push(contact(3, "Bruno"));
    let html = Run::at(open_with(me("Sam", "sam"), rows, 0)).html();
    let rows = rows_of(&html);
    assert_eq!(rows.len(), 3, "{html}");
    for (row, groups) in rows.iter().zip(["0101", "2828"]) {
        let said = row.find("class=\"account-said\"").expect("it is said");
        let name = row.find("<bdi>").expect("a name");
        let line = row.find(&drawn_mark(groups)).expect("it is drawn");
        assert!(said < name && name < line, "{row}");
    }
    assert!(!rows[2].contains("account-"), "{}", rows[2]);
}

#[test]
fn a_name_that_nobody_else_has_changes_no_markup() {
    let html = Run::at(open_with_two()).html();
    assert!(!html.contains("account-line"), "{html}");
    assert!(!html.contains("account-said"), "{html}");
    let shell = chatting(ada(Trust::NotVerified), read(Vec::new()));
    let html = Run::at(shell).html();
    assert!(!html.contains("chat-who"), "{html}");
    assert!(!html.contains(&escaped(&say(text::CHAT_LINE))), "{html}");
}

#[test]
fn a_row_with_a_message_keeps_it_beside_the_mark() {
    let mut shell = open_with(me("Sam", "sam"), two_adas(), 0);
    let chat = chat_row(contact(1, "Ada"), Direction::Received, "See you", 1_000);
    shell.chats.rows = vec![chat];
    let html = Run::at(shell).html();
    let rows = rows_of(&html);
    let row = rows.iter().find(|row| row.contains("See you")).expect("it");
    assert!(row.contains(&drawn_mark("0101")), "{row}");
}

#[test]
fn a_contact_on_a_page_that_is_not_read_marks_the_one_on_the_screen() {
    let mut shell = open_with_two();
    shell.contacts.more = Some(ContactsCursor::new(1));
    let mut run = Run::at(shell);
    assert!(!run.html().contains("account-line"));
    let mut every = open_with_two().contacts.rows;
    every.push(contact(77, "Ada"));
    run.apply(news(&every));
    let html = run.html();
    assert_eq!(html.matches("account-line").count(), 1, "{html}");
    assert!(html.contains(&drawn_mark("0101")), "{html}");
}

#[test]
fn the_head_of_a_chat_and_the_composer_say_that_another_contact_has_the_name() {
    let line = escaped(&say(text::CHAT_LINE));
    for trust in [Trust::NotVerified, Trust::Verified] {
        let mut shell = chatting(ada(trust), read(Vec::new()));
        shell.contacts.rows = vec![ada(trust), contact(40, "ada")];
        let html = Run::at(shell).html();
        let head = part(&html, "class=\"chat-who\"", "</header>");
        assert!(head.contains(&drawn_mark("0101")), "{head}");
        let said = head.find("class=\"account-said\"").expect("it is said");
        assert!(
            said < head.find("<bdi>Ada</bdi>").expect("a name"),
            "{head}"
        );
        // A contact the person compared needs no line.
        assert_eq!(html.contains(&line), trust != Trust::Verified, "{html}");
    }
}

#[test]
fn a_stranger_with_the_name_marks_the_chat_and_warns_of_nothing() {
    let mut run = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new())));
    run.apply(news(&[ada(Trust::NotVerified)]));
    let html = run.html();
    assert!(html.contains("chat-who"), "{html}");
    assert!(!html.contains(&escaped(&say(text::CHAT_LINE))), "{html}");
}

#[test]
fn the_details_say_it_over_the_rows_and_keep_the_whole_number() {
    let title = escaped(&say(SHARED_NAME.title));
    let shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
    assert!(!Run::at(shell.clone()).html().contains(&title));
    let mut run = Run::at(shell);
    run.apply(news(&two_adas()));
    let html = run.html();
    let page = part(&html, "class=\"details\"", "</section>");
    assert_eq!(page.matches(&title).count(), 1, "{page}");
    assert!(page.contains(account_number(1).text()), "{page}");
}

/// The page of the requests with the one of "Ada" (11) chosen.
fn on_the_request() -> Shell {
    let mut shell = open_with(me("Sam", "sam"), vec![contact(3, "Bruno")], 0);
    shell.requests.list = Some(request_list(vec![request(11, Some("Ada"), 0)]));
    let chosen = after(
        after(shell, UserEvent::RequestsPressed),
        UserEvent::RequestPressed(key(11)),
    );
    holding(chosen, Texts::Held(request_texts(&[(1_000, "Hi Sam")])))
}

#[test]
fn the_panel_of_a_request_says_that_a_contact_has_the_name_of_the_sender() {
    let title = escaped(&say(SHARED_NAME.title));
    let mut run = Run::at(on_the_request());
    run.apply(news(&[contact(3, "Bruno")]));
    assert!(!run.html().contains(&title), "{}", run.html());
    let mut newer = known(&two_adas());
    newer.version = 3;
    run.apply(ShellEvent::Runtime(ChatEvent::NamesChanged(newer.into())));
    let html = run.html();
    assert_eq!(html.matches(&title).count(), 1, "{html}");
}

#[test]
fn the_card_of_a_contact_just_added_says_it() {
    let title = escaped(&say(SHARED_NAME.title));
    let phase = AddPhase::Added {
        added: added(40, "Ada"),
        check: Check::Idle,
    };
    let mut run = Run::at(flow(Way::Card, phase));
    assert!(!run.html().contains(&title), "{}", run.html());
    run.apply(news(&[contact(1, "Ada"), contact(40, "Ada")]));
    let html = run.html();
    assert_eq!(html.matches(&title).count(), 1, "{html}");
}

/// Every question about one account called "Ada", and the control of its
/// action.
fn questions() -> Vec<(&'static str, Shell, ShellControl)> {
    let row = || ada(Trust::NotVerified);
    let opened = details(Trust::NotVerified, Number::Hidden, Check::Idle);
    let chat = chatting(row(), read(Vec::new()));
    let result = AddPhase::Chosen {
        typed: SearchText::new("ada".to_owned()),
        found: vec![found(5, "Ada")],
        chosen: found(5, "Ada"),
        step: AddStep::Preview,
    };
    vec![
        (
            "add",
            after_results(flow(Way::Username, result)),
            ShellControl::AddConfirm,
        ),
        (
            "accept",
            after(on_the_request(), UserEvent::RequestAcceptPressed),
            ShellControl::RequestConfirm,
        ),
        (
            "delete a request",
            after(on_the_request(), UserEvent::RequestDeletePressed),
            ShellControl::RequestConfirm,
        ),
        (
            "delete a contact",
            after(opened, UserEvent::DeletePressed),
            ShellControl::DeleteConfirm,
        ),
        (
            "delete a history",
            after(chat, UserEvent::EraseThisPressed),
            ShellControl::EraseConfirm,
        ),
    ]
}

/// Every question of [`questions`] with its press held.
pub(super) fn held_questions() -> Vec<(String, Shell)> {
    let hold = |(what, mut shell, action): (&str, Shell, ShellControl)| {
        let mut newer = known(&two_adas());
        newer.version = 3;
        let press = match action {
            ShellControl::AddConfirm => UserEvent::AddConfirmed,
            ShellControl::RequestConfirm => UserEvent::RequestConfirmed,
            ShellControl::DeleteConfirm => UserEvent::DeleteConfirmed,
            ShellControl::EraseConfirm => UserEvent::EraseConfirmed,
            other => panic!("{other:?} is not the action of a question"),
        };
        for event in [
            news(&[contact(1, "Ada"), contact(3, "Bruno")]),
            ShellEvent::Runtime(ChatEvent::NamesChanged(newer.into())),
        ] {
            let outcome = shell.apply(event);
            assert!(matches!(outcome, Outcome::Moved(_)), "{what}: {outcome:?}");
        }
        (format!("{what}, held"), after(shell, press))
    };
    questions().into_iter().map(hold).collect()
}

/// The question of `shell` to add an account, opened by the press on its
/// result.
fn after_results(mut shell: Shell) -> Shell {
    if let Some(flow) = &mut shell.add {
        flow.phase = AddPhase::Results {
            typed: SearchText::new("ada".to_owned()),
            found: vec![found(5, "Ada")],
        };
    }
    after(shell, UserEvent::ResultPressed(key(5)))
}

/// The titles of the notes of the question in `html` that are seen, and those
/// that are laid out behind them.
fn notes_of(html: &str) -> (Vec<String>, Vec<String>) {
    let slot = part(html, "class=\"note-slot\"", "</footer>");
    let mut seen = Vec::new();
    let mut unseen = Vec::new();
    for (_, notice) in NAME_NOTES {
        let title = escaped(&say(notice.title));
        let at = slot
            .find(&title)
            .unwrap_or_else(|| panic!("no {title}: {slot}"));
        let before = &slot[..at];
        let note = before.rfind("role=\"note\"").expect("a note");
        let hidden = before[..note]
            .rfind("<div")
            .and_then(|div| before[..div].rfind('<'))
            .is_some_and(|tag| before[tag..note].contains("class=\"unseen\" aria-hidden=\"true\""));
        if hidden { &mut unseen } else { &mut seen }.push(title);
    }
    (seen, unseen)
}

/// Asserts that the question in `html` shows the note `says` and no other.
#[track_caller]
fn assert_says(html: &str, says: NoteSays, what: &str) {
    let (seen, unseen) = notes_of(html);
    let of = |shown: bool| -> Vec<String> {
        NAME_NOTES
            .iter()
            .filter(|(state, _)| (*state == says) == shown)
            .map(|(_, notice)| escaped(&say(notice.title)))
            .collect()
    };
    assert_eq!((seen, unseen), (of(true), of(false)), "{what}: {html}");
}

/// Whether the backend was asked to do what a question is about.
fn acted(run: &Run) -> bool {
    run.chat.calls().iter().any(|call| {
        matches!(
            call,
            ChatCall::AddFound(..)
                | ChatCall::AcceptRequest(..)
                | ChatCall::DeleteRequest(..)
                | ChatCall::DeleteContact(..)
                | ChatCall::DeleteHistory(..)
        )
    })
}

#[test]
fn a_question_changes_its_note_at_once_and_holds_one_press() {
    let late = escaped(&say(text::LATE_TITLE));
    for (what, shell, action) in questions() {
        let mut run = Run::at(shell);
        assert_says(&run.html(), NoteSays::Plain, what);
        assert!(!region(&run.html()).contains(&late), "{what}");

        // One contact "Ada": like the name of a stranger, and the contact itself
        // in the other questions.
        run.apply(news(&[contact(1, "Ada"), contact(3, "Bruno")]));
        let of_a_stranger = matches!(what, "add" | "accept" | "delete a request");
        if !of_a_stranger {
            assert_says(&run.html(), NoteSays::Plain, what);
            let mut newer = known(&two_adas());
            newer.version = 3;
            run.apply(ShellEvent::Runtime(ChatEvent::NamesChanged(newer.into())));
        }
        assert_says(&run.html(), NoteSays::Shared, what);
        assert_eq!(region(&run.html()), "", "{what}");

        assert!(run.press(action), "{what}");
        assert!(!acted(&run), "{what}: the press was not held");
        let html = run.html();
        assert_says(&html, NoteSays::Late, what);
        assert_eq!(
            region(&html),
            format!("<p class=\"for-assistive\">{late}</p>"),
            "{what}"
        );
        assert!(html.contains("role=\"dialog\""), "{what}: {html}");
        // The action stays on, so the focus stays where it is.
        let form = format!("form=\"{}\"", action.form().expect("a fixed form"));
        let button = html
            .split("<button")
            .find(|tag| tag.contains(&form))
            .expect("the button");
        let tag = button.split('>').next().unwrap_or_default();
        assert!(!tag.contains("aria-disabled=\"true\""), "{what}: {tag}");
    }
}

#[test]
fn a_contact_that_cannot_be_read_takes_no_note_and_no_line_away() {
    let not_whole = |rows: &[ContactLine]| {
        let known = KnownNames {
            whole: false,
            version: 3,
            ..known(rows)
        };
        ShellEvent::Runtime(ChatEvent::NamesChanged(known.into()))
    };
    for (what, shell, action) in questions() {
        let mut run = Run::at(shell);
        run.apply(not_whole(&two_adas()));
        assert_says(&run.html(), NoteSays::Shared, what);
        run.press(action);
        assert!(!acted(&run), "{what}: the press was not held");
    }
    let mut run = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new())));
    run.apply(not_whole(&two_adas()));
    let html = run.html();
    assert!(html.contains(&escaped(&say(text::CHAT_LINE))), "{html}");
}

#[test]
fn a_held_press_asks_for_its_wait_and_acts_after_it() {
    for (what, shell, action) in questions() {
        let mut run = Run::at(shell);
        run.apply(news(&[contact(1, "Ada"), contact(3, "Bruno")]));
        let mut newer = known(&two_adas());
        newer.version = 3;
        run.apply(ShellEvent::Runtime(ChatEvent::NamesChanged(newer.into())));
        run.press(action);
        assert!(!acted(&run), "{what}");
        let op = run.model().held_wait().expect("the wait of the press");
        run.apply(ShellEvent::Port(PortAnswer::HeldOver { op }));
        run.press(action);
        assert!(acted(&run), "{what}: {:?}", run.chat.calls());
    }
}

#[test]
fn no_text_of_the_marks_holds_a_name_in_any_language() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let mut shell = chatting(ada(Trust::NotVerified), read(Vec::new()));
        shell.contacts.rows = two_adas();
        assert!(matches!(shell.main(), Main::Conversation(_)));
        let html = Run::speaking(shell, language).html();
        let area = part(&html, "class=\"composer-area\"", "<form");
        assert!(area.contains("role=\"note\""), "{area}");
        assert!(!area.contains("Ada"), "{area}");
        assert_eq!(
            area.contains(&escaped(&say(text::CHAT_LINE))),
            language == Language::ENGLISH,
            "{area}"
        );
    }
}

#[test]
fn the_notes_lie_on_one_another_and_the_mark_is_never_cut() {
    let css = sheet();
    for class in ["note-slot", "unseen", "chat-who"] {
        assert!(has_rule_for(&css, class), "{class}");
    }
    let hidden = rule_body(&css, ".note-slot > .unseen").expect("the rule");
    assert!(
        declarations(&hidden).contains(&"visibility: hidden".to_owned()),
        "{hidden}"
    );
    let line = rule_body(&css, ".account-line").expect("the rule");
    for cut in ["ellipsis", "nowrap"] {
        assert!(!line.contains(cut), "{line}");
    }
}
