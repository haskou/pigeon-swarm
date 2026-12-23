// SPDX-License-Identifier: AGPL-3.0-only
//! The messages of a chat in the page: the box that starts at its end, what an
//! older page and another chat do to it, a message that is not drawn whole, and
//! the one status region beside the box.

use dioxus::core::{AttributeValue, Mutation};
use dioxus::prelude::WritableExt;

use super::conversation::{ada, chatting, read};
use super::{Run, say, sheet};
use crate::components::hold::Added;
use crate::model::shell::{
    Conversation, LocalLine, Main, MessageKey, Origin, PortAnswer, SendTicket, Shell, ShellEvent,
    UserEvent,
};
use crate::port::chat::{
    ChatEvent, ContactLine, ContactName, Direction, HistoryPosition, Line, MAX_MESSAGE_BYTES,
    MessageText, SendFault, Trust,
};
use crate::port::doubles::chat::{ChatCall, at, contact, key, line, row, sent_at, slice};
use crate::screens::shell::handlers::{FieldForm, more_form};
use crate::test_probes::{PAYLOADS, declarations, escaped, rule_body, visible};
use crate::text::Language;
use crate::text::cut::{ELEMENTS_PER_PIECE, LINES_PER_PIECE};
use crate::text::shell::chat as text;

/// The messages one page of the history holds.
const PAGE: u64 = 50;

/// The chat with Ada, holding `lines`.
fn chat(lines: Vec<Line>) -> Shell {
    chatting(ada(Trust::NotVerified), read(lines))
}

/// Messages of Ada at `places`, each with its place as its text.
fn numbered(places: std::ops::Range<u64>) -> Vec<Line> {
    places
        .map(|place| line(place, Direction::Received, &format!("m{place}."), 1_000))
        .collect()
}

/// A text of `count` lines: "line 0." and so on.
fn lines(count: usize) -> String {
    let lines: Vec<String> = (0..count).map(|number| format!("line {number}.")).collect();
    lines.join("\n")
}

/// The chat with one message of `pieces` pieces, at place 0.
fn long(pieces: usize) -> Shell {
    chat(vec![line(
        0,
        Direction::Received,
        &lines(LINES_PER_PIECE * pieces),
        1_000,
    )])
}

/// The form of "Show more of it" under the stored message at `place`.
fn more_at(place: HistoryPosition) -> String {
    more_form(MessageKey::Stored(row(place.value())), Some(place))
}

/// Presses "Show more of it" under the message at place 0.
fn show_more(run: &mut Run) {
    assert!(run.page.submit(&more_at(at(0)), &[]), "the page navigated");
    run.page.redraw();
}

/// What marks a part of a page that a screen reader reads aloud by itself and
/// that is no status region: the shell has none.
pub(super) const OTHER_LIVE_PARTS: [&str; 6] = [
    "aria-live",
    "role=\"log\"",
    "role=\"alert\"",
    "role=\"timer\"",
    "role=\"marquee\"",
    "<output",
];

/// `html` without the answer lines of its Copy buttons, and those lines: the
/// box of a whole node ID has a status region of its own, under the box.
pub(super) fn without_copy_lines(html: &str) -> (String, Vec<&str>) {
    let mut parts = html.split("<p class=\"code-help\" role=\"status\">");
    let mut rest = parts.next().unwrap_or_default().to_owned();
    let lines = parts
        .map(|part| {
            let (line, after) = part.split_once("</p>").expect("the line ends");
            rest.push_str(after);
            line
        })
        .collect();
    (rest, lines)
}

/// The content of each status region of `html`, whole. A region is one of the
/// two of the shell, with its class and its role and nothing else.
#[track_caller]
pub(super) fn regions(html: &str) -> Vec<&str> {
    let known = ["doing", "for-assistive"].map(|class| {
        let tag = format!("<div class=\"{class}\" role=\"status\">");
        html.matches(&tag).count()
    });
    assert_eq!(
        html.matches("role=\"status\"").count(),
        known.iter().sum::<usize>(),
        "a status region of another form: {html}"
    );
    html.split(" role=\"status\">")
        .skip(1)
        .map(|rest| {
            // The region ends with the first end of a `div` that began before it.
            let mut from = 0;
            loop {
                let end = from + rest[from..].find("</div>").expect("the region ends");
                let began = rest[..end].matches("<div").count();
                if began == rest[..end].matches("</div>").count() {
                    return &rest[..end];
                }
                from = end + "</div>".len();
            }
        })
        .collect()
}

/// The content of the one status region of `html`.
#[track_caller]
pub(super) fn region(html: &str) -> &str {
    let regions = regions(html);
    let [region] = regions.as_slice() else {
        panic!("{} status regions: {html}", regions.len());
    };
    region
}

/// The messages of `html`, without the rest of the page.
fn lines_of(html: &str) -> &str {
    let (_, rest) = html
        .split_once("<div class=\"chat-lines\">")
        .expect("the box");
    rest.split("role=\"status\"").next().unwrap_or_default()
}

/// The text of the region as the page draws it.
fn spoken(words: &str) -> String {
    format!("<p>{}</p>", escaped(words))
}

/// The elements in the bodies of the messages of `html`.
fn elements_of_bodies(html: &str) -> usize {
    html.split("<div class=\"message-body\">")
        .skip(1)
        .map(|rest| {
            let body = rest.split("</article>").next().unwrap_or_default();
            let body = body.split("<form").next().unwrap_or_default();
            1 + ["<p dir", "<div", "<span"]
                .iter()
                .map(|tag| body.matches(tag).count())
                .sum::<usize>()
        })
        .sum()
}

#[test]
fn the_stream_starts_at_its_end() {
    let sheet = sheet();
    let stream = rule_body(&sheet, ".chat-stream").expect("a rule");
    assert!(
        stream.contains("flex-direction: column-reverse"),
        "{stream}"
    );
    assert!(stream.contains("overflow-y: auto"), "{stream}");
    let lines = rule_body(&sheet, ".chat-lines").expect("a rule");
    assert!(lines.contains("flex-direction: column;"), "{lines}");
    let html = Run::at(chat(numbered(0..3))).html();
    assert!(
        html.contains("<div class=\"chat-stream\"><div class=\"chat-lines\">"),
        "the box has one child: {html}"
    );
}

#[test]
fn the_messages_stay_in_reading_order_in_the_page() {
    let html = Run::at(chat(numbered(0..3))).html();
    let places: Vec<usize> = [
        "m0.",
        "m1.",
        "m2.",
        "class=\"end-mark\"",
        "class=\"composer\"",
    ]
    .iter()
    .map(|one| html.find(one).unwrap_or_else(|| panic!("{one}: {html}")))
    .collect();
    assert!(places.is_sorted(), "{places:?}");
}

#[test]
fn the_end_mark_is_the_last_of_the_list_and_absent_with_no_stored_message() {
    let mark = "<div class=\"end-mark\" aria-hidden=\"true\"></div>";
    let html = Run::at(chat(numbered(0..3))).html();
    assert!(
        html.contains(&format!("</article>{mark}</div></div>")),
        "{html}"
    );
    assert!(!Run::at(chat(Vec::new())).html().contains(mark));
}

/// The paragraphs of the one message of `html`, with the text of each.
fn paragraphs(html: &str) -> Vec<String> {
    let body = html
        .split_once("message-body")
        .and_then(|(_, rest)| rest.split_once("</article>"))
        .map(|(body, _)| body.split("<form").next().unwrap_or_default())
        .expect("a message");
    body.split("<p dir=\"auto\"")
        .skip(1)
        .map(|rest| {
            let inside = rest.split("</p>").next().unwrap_or_default();
            let text = inside.split('<').filter_map(|part| part.split_once('>'));
            text.map(|(_, words)| words).collect()
        })
        .collect()
}

#[test]
fn a_line_cut_in_the_middle_stays_one_paragraph_with_its_whole_text() {
    let solid = "x".repeat(4_500);
    let words = "\u{5e9}\u{5dc}\u{5d5}\u{5dd} abc ".repeat(600);
    for long in [solid, words] {
        let text = format!("before\n{long}\nafter");
        let message = line(0, Direction::Received, &text, 1_000);
        let mut run = Run::at(chat(vec![message]));
        for _ in 0..2 {
            show_more(&mut run);
        }
        let html = run.html();
        assert!(!html.contains("cut-note"), "all of it is drawn");
        assert_eq!(paragraphs(&html), ["before", &long, "after"]);
    }
}

/// How many messages the page made anew with `edits`.
fn texts_made(edits: &[Mutation]) -> Vec<String> {
    edits
        .iter()
        .filter_map(|edit| match edit {
            Mutation::CreateTextNode { value, .. } | Mutation::SetText { value, .. } => {
                Some(value.clone())
            }
            _ => None,
        })
        .filter(|value| value.starts_with('m') && value.ends_with('.'))
        .collect()
}

#[test]
fn an_older_page_and_a_new_message_make_only_their_own_elements() {
    let mut run = Run::at(chat(numbered(PAGE..2 * PAGE)));
    run.apply(ShellEvent::User(UserEvent::OlderPressed));
    let edits = run.apply(ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: Some(at(PAGE)),
        answer: Ok(slice(numbered(PAGE - 2..PAGE))),
    }));
    assert_eq!(texts_made(&edits), ["m48.", "m49."]);
    let edits = run.apply(ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(numbered(2 * PAGE..2 * PAGE + 1))),
    }));
    assert_eq!(texts_made(&edits), ["m100."]);
}

/// The elements `edits` made that hear `kind`.
fn made_hearing(edits: &[Mutation], kind: &str) -> usize {
    edits
        .iter()
        .filter(|edit| matches!(edit, Mutation::NewEventListener { name, .. } if name == kind))
        .count()
}

/// The chat that `run` shows.
#[track_caller]
fn open_chat(run: &Run) -> Conversation {
    match run.model().main {
        Main::Conversation(chat) => chat,
        Main::Home | Main::Contact(_) | Main::Requests(_) => panic!("no chat is open"),
    }
}

/// How often `edits` wrote the class of the scroll box on a new element.
fn boxes_made(edits: &[Mutation]) -> usize {
    edits
        .iter()
        .filter(|edit| {
            matches!(
                edit,
                Mutation::SetAttribute { name: "class", value: AttributeValue::Text(class), .. }
                    if class == "chat-stream"
            )
        })
        .count()
}

#[test]
fn each_opening_of_a_chat_has_a_new_box_and_a_new_message_does_not() {
    let mut shell = chat(numbered(0..3));
    shell.contacts.rows.push(contact(2, "Bruno"));
    let mut run = Run::at(shell);
    let page = |with| PortAnswer::PageLoaded {
        with,
        older: None,
        answer: Ok(slice(numbered(3..4))),
    };
    let edits = run.apply(ShellEvent::Port(page(key(1))));
    assert_eq!(boxes_made(&edits), 0, "{edits:?}");
    for with in [key(2), key(1)] {
        let edits = run.apply(ShellEvent::User(UserEvent::ChatPressed(with)));
        assert_eq!(boxes_made(&edits), 1, "{edits:?}");
        run.apply(ShellEvent::Port(page(with)));
    }
    // The same contact opened again, with no other chat drawn between the two.
    let mut chat = open_chat(&run);
    chat.opening += 1;
    let mut again = run.model();
    again.main = Main::Conversation(chat);
    let mut shell = run.shell.get().expect("the page was drawn");
    let edits = run.page.change(move || shell.set(again));
    assert_eq!(boxes_made(&edits), 1, "{edits:?}");
}

#[test]
fn each_new_newest_message_press_and_release_has_a_new_end_mark() {
    let mut run = Run::at(long(3));
    let receive = |place| {
        ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(numbered(place..place + 1))),
        })
    };
    let press = ShellEvent::User(UserEvent::MorePressed(MessageKey::Stored(row(0))));
    for event in [receive(1), press, receive(2)] {
        let edits = run.apply(event);
        assert_eq!(made_hearing(&edits, "visible"), 1, "{edits:?}");
    }
    run.page.send_last("visible", visible(false));
    let edits = run.apply(receive(3));
    assert_eq!(made_hearing(&edits, "visible"), 0, "it waits: {edits:?}");
    let edits = run.apply(ShellEvent::End {
        place: open_chat(&run).end_place().expect("an end mark"),
        in_view: true,
    });
    assert_eq!(made_hearing(&edits, "visible"), 1, "{edits:?}");
}

#[test]
fn a_message_waits_while_the_end_mark_is_out_of_view_and_is_drawn_when_it_is_back() {
    let mut run = Run::at(chat(numbered(0..3)));
    run.page.send_last("visible", visible(false));
    run.apply(ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(numbered(3..4))),
    }));
    assert!(!run.html().contains("m3."), "{}", run.html());
    run.page.send_last("visible", visible(true));
    run.page.redraw();
    assert!(run.html().contains("m3."), "{}", run.html());
}

#[test]
fn the_sheet_measures_what_was_added_and_snaps_the_box_to_where_the_view_stood() {
    let sheet = sheet();
    for (selector, rule) in [
        (".chat-stream.held", "scroll-snap-type: y mandatory"),
        (".hold-place", "scroll-snap-align: end"),
        (".hold-place", "bottom: anchor(--added-step top, 0px)"),
        (".added-step", "bottom: anchor(--added-step top, 0px)"),
        (".added-step", "height: anchor-size(--added-size height)"),
        (
            ".added-step.text",
            "height: round(nearest, anchor-size(--added-size height), 1lh)",
        ),
        (
            ".added-step.text.whole",
            "height: calc(round(nearest, anchor-size(--added-size height), 1lh) - 56px)",
        ),
        (".added-size", "top: anchor(--added-from bottom)"),
        (".added-size", "bottom: anchor(--added-to bottom)"),
        (".added-size.stored", "top: anchor(--stored-from top)"),
        (".added-size.stored", "bottom: anchor(--stored-to bottom)"),
        (".added-size.session", "top: anchor(--session-from top)"),
        (".added-size.session", "bottom: anchor(--session-to bottom)"),
        (".added-from", "anchor-name: --added-from"),
        (".added-to", "anchor-name: --added-to"),
        (".stored-from", "anchor-name: --stored-from"),
        (".stored-to", "anchor-name: --stored-to"),
        (".session-from", "anchor-name: --session-from"),
        (".session-to", "anchor-name: --session-to"),
        (
            ".stored-from.stored-to",
            "anchor-name: --stored-from, --stored-to",
        ),
        (
            ".session-from.session-to",
            "anchor-name: --session-from, --session-to",
        ),
        (".added-size", "anchor-name: --added-size"),
        (".added-step", "anchor-name: --added-step"),
        (".chat-lines", "position: relative"),
        (".message", "anchor-scope: --added-from, --added-to"),
        // Under a page that is read, the button that asked for it leaves
        // no gap.
        (".chat-older", "min-height: 60px"),
    ] {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        assert!(
            declarations(&body).iter().any(|one| one == rule),
            "{selector}: {body}"
        );
    }
    let hidden = rule_body(&sheet, ".added-size, .added-step, .hold-place").expect("a rule");
    for rule in ["position: absolute", "visibility: hidden"] {
        assert!(hidden.contains(rule), "{hidden}");
    }
}

/// The page while the view is held: `step` once, and the place after it.
#[track_caller]
fn assert_held(html: &str, step: &str) {
    assert!(html.contains("<div class=\"chat-stream held\">"), "{html}");
    let step = format!("<div class=\"{step}\" aria-hidden=\"true\"></div>");
    let (_, after) = html.split_once(&step).unwrap_or_else(|| panic!("{html}"));
    assert!(!after.contains(&step), "{html}");
    let place = "<div class=\"hold-place\" aria-hidden=\"true\"></div></div></div>";
    assert!(after.contains(place), "{html}");
}

/// The page while the view is free.
#[track_caller]
fn assert_free(html: &str) {
    assert!(html.contains("<div class=\"chat-stream\">"), "{html}");
    for class in ["added-", "stored-", "session-from", "hold-place"] {
        assert!(
            !html.contains(&format!("class=\"{class}")),
            "{class}: {html}"
        );
    }
}

#[test]
fn show_more_at_the_end_holds_the_view_until_the_mark_of_that_press_answers() {
    let mut run = Run::at(long(3));
    run.page.send_last("visible", visible(true));
    for (step, line_before) in [
        ("added-step text", LINES_PER_PIECE - 1),
        ("added-step text whole", 2 * LINES_PER_PIECE - 1),
    ] {
        show_more(&mut run);
        let html = run.html();
        assert_held(&html, step);
        let from = format!("<p dir=\"auto\" class=\"added-from\">line {line_before}.</p>");
        assert!(html.contains(&from), "{html}");
        assert!(
            html.contains("<div class=\"message-body added-to\">"),
            "{html}"
        );
        run.page.send_last("visible", visible(true));
        run.page.redraw();
        assert_free(&run.html());
    }
}

#[test]
fn a_second_press_and_another_one_before_the_mark_answers_keep_the_place_of_the_first() {
    let first = format!(
        "<p dir=\"auto\" class=\"added-from\">line {}.</p>",
        LINES_PER_PIECE - 1
    );
    let mut messages = numbered(1..3);
    messages.push(line(
        3,
        Direction::Received,
        &lines(LINES_PER_PIECE * 3),
        1_000,
    ));
    let more = || ShellEvent::User(UserEvent::MorePressed(MessageKey::Stored(row(3))));
    for (event, step) in [
        (more(), "added-step text whole"),
        (ShellEvent::User(UserEvent::OlderPressed), "added-step text"),
    ] {
        let mut run = Run::at(chat(messages.clone()));
        run.page.send_last("visible", visible(true));
        run.apply(more());
        run.apply(event);
        let html = run.html();
        assert_held(&html, step);
        assert!(html.contains(&first), "{html}");
        assert_eq!(html.matches("added-from").count(), 1, "{html}");
    }
}

#[test]
fn a_press_that_goes_on_with_a_line_measures_from_the_part_that_was_there() {
    let text = "x".repeat(4_500);
    let mut run = Run::at(chat(vec![line(0, Direction::Received, &text, 1_000)]));
    run.page.send_last("visible", visible(true));
    show_more(&mut run);
    let html = run.html();
    assert_held(&html, "added-step text");
    assert!(html.contains("<span class=\"added-from\">xxx"), "{html}");
    assert_eq!(html.matches("added-from").count(), 1, "{html}");
    run.page.send_last("visible", visible(true));
    show_more(&mut run);
    let html = run.html();
    assert_held(&html, "added-step text whole");
    let last = "<span class=\"message-piece added-from\" tabindex=\"-1\">xxx";
    assert!(html.contains(last), "{html}");
    let focus = "<span class=\"message-piece\" tabindex=\"-1\" autofocus=true>xxx";
    assert_eq!(html.matches(focus).count(), 1, "{html}");
    assert_eq!(lines_of(&html).matches("autofocus").count(), 1, "{html}");
}

#[test]
fn messages_that_waited_are_measured_from_the_first_to_the_last_over_a_refused_own_one() {
    let shell =
        super::conversation::pending(chat(numbered(0..3)), 6, "refused", Some(SendFault::NotSent));
    let mut run = Run::at(shell);
    run.page.send_last("visible", visible(false));
    // The next day: the day line belongs to what was added.
    let waiting = (3..6)
        .map(|place| {
            let text = format!("m{place}.");
            line(place, Direction::Received, &text, 90_000_000)
        })
        .collect();
    run.apply(ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(waiting)),
    }));
    run.page.send_last("visible", visible(true));
    run.page.redraw();
    let html = run.html();
    assert_held(&html, "added-step");
    assert_eq!(
        html.matches("<div class=\"chat-day stored-from\">").count(),
        1
    );
    assert_eq!(html.matches("stored-from").count(), 1, "{html}");
    assert_eq!(html.matches("stored-to").count(), 1, "{html}");
    let find = |one: &str| html.find(one).unwrap_or_else(|| panic!("{one}: {html}"));
    let order = [
        "m2.",
        "stored-from",
        "m3.",
        "m4.",
        "stored-to",
        "m5.",
        "added-size stored",
        "refused",
        "end-mark",
        "hold-place",
    ]
    .map(find);
    assert!(order.is_sorted(), "{order:?}");
    run.page.send_last("visible", visible(false));
    run.page.redraw();
    assert_free(&run.html());
}

#[test]
fn one_message_of_the_session_that_waited_is_a_run_of_its_own() {
    let mut run = Run::at(chat(numbered(0..1)));
    run.page.send_last("visible", visible(false));
    run.apply(ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
        from: key(1),
        text: MessageText::new("not stored".to_owned()),
    }));
    assert!(!run.html().contains("not stored"));
    run.page.send_last("visible", visible(true));
    run.page.redraw();
    let html = run.html();
    assert_held(&html, "added-step");
    let one = "<article class=\"message session-from session-to\">";
    assert_eq!(html.matches(one).count(), 1, "{html}");
    assert!(html.contains("added-size session"), "{html}");
}

/// The names of the classes in the selector `head`.
fn class_names(head: &str) -> impl Iterator<Item = &str> {
    let is_part = |one: char| one.is_ascii_alphanumeric() || one == '-' || one == '_';
    head.split('.')
        .skip(1)
        .filter_map(move |rest| rest.split(|one| !is_part(one)).next())
}

/// How many rules of `sheet` are about a part of a message, and what they
/// declare that hides a text.
fn hidden_parts(sheet: &str) -> (usize, Vec<String>) {
    let mut names = vec!["message-body", "message-piece", "message-main", "message"];
    for added in [Added::Text { whole: false }, Added::Stored, Added::Session] {
        names.extend([added.from(), added.to()]);
    }
    let (mut seen, mut hidden) = (0, Vec::new());
    for rule in sheet.split('}') {
        let Some((head, body)) = rule.rsplit_once('{') else {
            continue;
        };
        if !class_names(head).any(|name| names.contains(&name)) {
            continue;
        }
        seen += 1;
        for one in declarations(body) {
            let name = one.split(':').next().unwrap_or_default();
            let hides = ["max-height", "height", "text-overflow", "clip-path"].contains(&name)
                || name.starts_with("overflow") && name != "overflow-wrap"
                || name.ends_with("line-clamp")
                || ["display: none", "visibility: hidden"].contains(&one.as_str());
            if hides {
                hidden.push(format!("{}: {one}", head.trim()));
            }
        }
    }
    (seen, hidden)
}

#[test]
fn no_rule_of_the_sheet_hides_a_part_of_a_message() {
    // What is not drawn is said by the box of the client, so nothing else may
    // cut a text.
    let (seen, hidden) = hidden_parts(&sheet());
    assert_eq!(hidden, Vec::<String>::new());
    assert!(seen >= 12, "only {seen} rules were met");
}

#[test]
fn a_rule_that_hides_a_part_of_a_message_is_found_in_any_selector() {
    for selector in [
        ".message-body",
        ".message.own",
        ".message-body.added-to",
        "div.stored-from",
        ".chat-lines > .session-to:hover",
    ] {
        let planted = format!("{selector} {{ overflow: hidden }}");
        let (_, hidden) = hidden_parts(&planted);
        assert_eq!(hidden, [format!("{selector}: overflow: hidden")]);
    }
    let (seen, _) = hidden_parts(".message-day { overflow: hidden }");
    assert_eq!(seen, 0, "a longer name is another class");
}

#[test]
fn the_read_of_the_chats_that_waited_is_done_when_the_end_mark_speaks() {
    // Any event the model takes may start the read that is due: its effect is
    // never dropped, or the rows of the side column would stay as they are for
    // good.
    let mut shell = chat(numbered(0..3));
    shell.chats.due = true;
    let mut run = Run::at(shell);
    let before = run.chat.calls().len();
    run.page.send_last("visible", visible(true));
    run.page.redraw();
    let calls = run.chat.calls();
    let reads = |call: &&ChatCall| matches!(call, ChatCall::Chats(..));
    assert_eq!(calls[before..].iter().filter(reads).count(), 1, "{calls:?}");
}

#[test]
fn a_page_of_the_largest_messages_with_only_line_feeds_draws_a_bounded_number_of_elements() {
    // One message ends its first piece inside a line, which has one element
    // more.
    let feeds = "\n".repeat(MAX_MESSAGE_BYTES);
    let inside = format!("{}{}", "\n".repeat(LINES_PER_PIECE - 1), "x".repeat(9_000));
    let page = (0..PAGE)
        .map(|place| {
            let text = if place == 0 { &inside } else { &feeds };
            line(place, Direction::Received, text, 1_000)
        })
        .collect();
    let html = Run::at(chat(page)).html();
    let bound = ELEMENTS_PER_PIECE * usize::try_from(PAGE).expect("a page fits");
    let drawn = elements_of_bodies(&html);
    assert!(drawn <= bound, "{drawn} elements, more than {bound}");
    assert_eq!(html.matches("class=\"cut-note\"").count(), 50);
}

#[test]
fn the_box_stands_outside_the_text_and_only_while_a_part_is_left() {
    let note = |html: &str| {
        (
            html.matches(&say(text::CUT_TEXT)).count(),
            html.matches(&say(text::CUT_MORE)).count(),
        )
    };
    let mut run = Run::at(long(2));
    let html = run.html();
    assert_eq!(note(&html), (1, 1));
    assert!(
        html.contains("</p></div><form id=\"shell-more-0\" class=\"cut-note\">"),
        "{html}"
    );
    // A screen reader says why with the button.
    assert!(html.contains("<p id=\"shell-more-0-text\" class=\"cut-note-text\">"));
    assert_eq!(
        html.matches("aria-describedby=\"shell-more-0-text\"")
            .count(),
        1
    );
    assert!(
        !html.contains(&format!("line {LINES_PER_PIECE}.")),
        "{html}"
    );
    show_more(&mut run);
    let html = run.html();
    assert_eq!(note(&html), (0, 0));
    assert!(
        html.contains(&format!("line {}.", 2 * LINES_PER_PIECE - 1)),
        "{html}"
    );
    assert_eq!(note(&Run::at(long(1)).html()), (0, 0));
}

#[test]
fn an_own_message_a_pending_one_and_one_not_stored_are_cut_in_the_same_way() {
    let tall = MessageText::new(lines(LINES_PER_PIECE + 1));
    let mut own = chat(vec![line(0, Direction::Sent, tall.as_text(), 1_000)]);
    own.local.insert(
        key(1),
        vec![LocalLine {
            number: 4,
            text: tall.clone(),
        }],
    );
    let own = super::conversation::pending(own, 6, tall.as_text(), None);
    let mut run = Run::at(own);
    for form in [
        more_at(at(0)),
        more_form(MessageKey::Session(4), None),
        more_form(MessageKey::Pending(SendTicket::new(6)), None),
    ] {
        assert!(run.page.submit(&form, &[]), "{form}");
        run.page.redraw();
        assert!(!run.html().contains(&format!("id=\"{form}\"")), "{form}");
    }
}

#[test]
fn a_message_of_an_unnamed_sender_is_cut_and_grows() {
    let mut shell = super::open();
    shell.unnamed = vec![LocalLine {
        number: 3,
        text: MessageText::new(lines(LINES_PER_PIECE + 1)),
    }];
    let mut run = Run::at(shell);
    let last = format!("line {LINES_PER_PIECE}.");
    assert!(!run.html().contains(&last));
    assert!(
        run.page
            .submit(&more_form(MessageKey::Session(3), None), &[])
    );
    run.page.redraw();
    assert!(run.html().contains(&last), "{}", run.html());
}

#[test]
fn a_press_that_leaves_a_part_keeps_the_button_and_says_that_more_is_shown() {
    let mut run = Run::at(long(3));
    assert_eq!(region(&run.html()), "");
    show_more(&mut run);
    let html = run.html();
    assert_eq!(region(&html), spoken(&say(text::CUT_SPOKEN_MORE)));
    assert!(run.page.shows_id("shell-more-0"));
    assert!(
        !lines_of(&html).contains("autofocus"),
        "the button keeps the focus: {html}"
    );
}

#[test]
fn the_last_press_gives_the_focus_to_the_piece_it_drew_and_says_that_all_is_shown() {
    let mut run = Run::at(long(3));
    show_more(&mut run);
    show_more(&mut run);
    let html = run.html();
    assert_eq!(region(&html), spoken(&say(text::CUT_SPOKEN_ALL)));
    let piece = "<div class=\"message-piece\" tabindex=\"-1\" autofocus=true><p dir=\"auto\">";
    let (_, after) = html.split_once(piece).unwrap_or_else(|| panic!("{html}"));
    assert!(
        after.starts_with(&format!("line {}.", 2 * LINES_PER_PIECE)),
        "{after}"
    );
    assert_eq!(lines_of(&html).matches("autofocus").count(), 1, "{html}");
}

#[test]
fn an_own_message_shown_whole_takes_no_focus_again_when_its_send_is_answered() {
    let tall = lines(LINES_PER_PIECE + 1);
    let shell = super::conversation::pending(chat(Vec::new()), 6, &tall, None);
    let mut run = Run::at(shell);
    let ticket = SendTicket::new(6);
    let press = UserEvent::MorePressed(MessageKey::Pending(ticket));
    run.apply(ShellEvent::User(press));
    assert!(lines_of(&run.html()).contains("autofocus"));
    run.apply(ShellEvent::Port(PortAnswer::Sent {
        to: key(1),
        text: MessageText::new(tall.clone()),
        origin: Origin::Typed,
        ticket,
        answer: Ok(sent_at(0, &tall)),
    }));
    let html = run.html();
    assert!(!lines_of(&html).contains("autofocus"), "{html}");
    assert!(html.contains(&format!("line {LINES_PER_PIECE}.")), "{html}");
    assert_eq!(region(&html), "");
}

#[test]
fn an_own_message_whose_text_goes_back_into_the_box_leaves_the_region_empty() {
    let tall = lines(LINES_PER_PIECE + 1);
    let shell = super::conversation::pending(chat(Vec::new()), 6, &tall, None);
    let mut run = Run::at(shell);
    let ticket = SendTicket::new(6);
    let press = UserEvent::MorePressed(MessageKey::Pending(ticket));
    run.apply(ShellEvent::User(press));
    assert_eq!(region(&run.html()), spoken(&say(text::CUT_SPOKEN_ALL)));
    run.apply(ShellEvent::Port(PortAnswer::Sent {
        to: key(1),
        text: MessageText::new(tall),
        origin: Origin::Typed,
        ticket,
        answer: Err(SendFault::HistoryFull),
    }));
    assert_eq!(region(&run.html()), "");
}

#[test]
fn the_last_press_keeps_the_text_typed_in_the_composer() {
    // The field holds what is typed, not the model: it is lost when its element
    // is made anew.
    let mut run = Run::at(long(2));
    let composer = FieldForm::Message(key(1)).form();
    let before = run.page.element(composer);
    show_more(&mut run);
    assert_eq!(run.page.element(composer), before);
}

#[test]
fn a_text_that_repeats_is_a_new_element_of_the_region() {
    let mut run = Run::at(long(4));
    let words = say(text::CUT_SPOKEN_MORE);
    for press in 1..=2 {
        let message = MessageKey::Stored(row(0));
        let edits = run.apply(ShellEvent::User(UserEvent::MorePressed(message)));
        let made = edits
            .iter()
            .any(|edit| matches!(edit, Mutation::CreateTextNode { value, .. } if *value == words));
        assert!(made, "press {press}: {edits:?}");
        assert_eq!(region(&run.html()), spoken(&words));
    }
}

#[test]
fn the_region_speaks_the_language_of_the_person() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = crate::text::Texts::new(crate::test_probes::catalogue().0, language);
        let mut run = Run::speaking(long(3), language);
        for key in [text::CUT_SPOKEN_MORE, text::CUT_SPOKEN_ALL] {
            show_more(&mut run);
            assert_eq!(region(&run.html()), spoken(words.plain(key).as_str()));
        }
    }
}

#[test]
fn the_region_is_the_same_whatever_a_person_wrote() {
    let after_two_presses = |name: &str, words: &str| {
        let ada = ContactLine {
            name: ContactName::chosen(name.to_owned()),
            ..contact(1, "x")
        };
        let tall = vec![words; LINES_PER_PIECE * 3].join("\n");
        let mut run = Run::at(chatting(
            ada,
            read(vec![line(0, Direction::Received, &tall, 1_000)]),
        ));
        let mut regions = vec![region(&run.html()).to_owned()];
        for _ in 0..2 {
            show_more(&mut run);
            regions.push(region(&run.html()).to_owned());
        }
        regions
    };
    let plain = after_two_presses("Ada", "hola");
    for payload in PAYLOADS {
        assert_eq!(after_two_presses(payload, payload), plain, "{payload}");
    }
}
