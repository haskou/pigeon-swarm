// SPDX-License-Identifier: AGPL-3.0-only
//! Untrusted text: isolated text nodes, and attribute values with no
//! direction control.

use dioxus::prelude::*;

use crate::components::untrusted::{
    MessageBody, Sentence, Untrusted, Written, attr_sentence, attr_text,
};
use crate::port::chat::MAX_MESSAGE_BYTES;
use crate::test_probes::{DIRECTION_CONTROLS as CONTROLS, english, render, user};
use crate::text::Part;
use crate::text::arguments::Named;
use crate::text::common::marker;
use crate::text::cut::{ELEMENTS_PER_PIECE, LINES_PER_PIECE};
use crate::text::names::{is_direction_control, plain_name};

#[test]
fn a_name_is_an_isolated_text_node() {
    let html = render(|| rsx! { Untrusted { text: user("Ada <b>") } });
    assert_eq!(html, "<bdi>Ada &#60;b&#62;</bdi>");
}

#[test]
fn a_message_is_one_paragraph_per_line_with_its_own_direction() {
    let html = render(
        || rsx! { MessageBody { text: user("one\nhttps://planted.example\n"), form: "more", onmore: |()| {} } },
    );
    assert_eq!(
        html,
        "<div class=\"message-body\"><p dir=\"auto\">one</p><p dir=\"auto\">https://planted.example</p><p dir=\"auto\"></p></div>"
    );
}

#[test]
fn a_message_of_the_largest_size_with_only_line_feeds_draws_a_bounded_number_of_elements() {
    let html = render(
        || rsx! { MessageBody { text: user(&"\n".repeat(MAX_MESSAGE_BYTES)), form: "more", onmore: |()| {} } },
    );
    // The box of the client under the text is no part of the body.
    let (body, _) = html.split_once("<form").expect("the box is there");
    let elements = body.matches("<div").count() + body.matches("<p ").count();
    assert!(elements <= ELEMENTS_PER_PIECE, "{elements} elements");
}

/// The text of each paragraph of `html`.
fn paragraphs(html: &str) -> Vec<&str> {
    html.split("<p dir=\"auto\">")
        .skip(1)
        .map(|rest| rest.split("</p>").next().unwrap_or_default())
        .collect()
}

/// The paragraphs of the first `pieces` pieces of the message `text`.
fn paragraphs_of(text: &str, pieces: usize) -> Vec<String> {
    let text = user(text);
    let html = render(move || {
        rsx! { MessageBody { text: text.clone(), pieces, form: "more", onmore: |()| {} } }
    });
    let body = html.split("<form").next().unwrap_or_default();
    paragraphs(body).into_iter().map(str::to_owned).collect()
}

/// Texts with empty lines, and the text of each paragraph they are drawn in.
const EMPTY_LINES: [(&str, &[&str]); 6] = [
    ("a\n\n\nb", &["a", "\n", "\n", "b"]),
    ("\na", &["\n", "a"]),
    ("a\n", &["a", ""]),
    ("a\n\n", &["a", "\n", ""]),
    ("\n\n", &["\n", "\n", ""]),
    ("", &[""]),
];

#[test]
fn an_empty_line_of_a_message_has_a_line_feed_as_its_text_but_not_the_last_line() {
    for (text, drawn) in EMPTY_LINES {
        assert_eq!(paragraphs_of(text, 1), drawn, "{text:?}");
    }
}

#[test]
fn an_empty_line_of_a_short_text_is_drawn_as_one_of_a_message() {
    for (text, drawn) in EMPTY_LINES {
        let html = render(move || rsx! { Written { text: user(text) } });
        assert_eq!(paragraphs(&html), drawn, "{text:?}");
    }
}

#[test]
fn an_empty_line_that_ends_a_piece_is_drawn_the_same_before_and_after_the_next_press() {
    let before = "a line\n".repeat(LINES_PER_PIECE - 1);
    let mut drawn = vec!["a line"; LINES_PER_PIECE - 1];
    drawn.push("\n");
    let goes_on = format!("{before}\nafter");
    assert_eq!(paragraphs_of(&goes_on, 1), drawn);
    // The text ends with the line feed that ended the piece.
    let ends = format!("{before}\n");
    assert_eq!(paragraphs_of(&ends, 1), drawn);
    for (text, last) in [(goes_on, "after"), (ends, "")] {
        let all = [drawn.as_slice(), &[last]].concat();
        assert_eq!(paragraphs_of(&text, 2), all, "{last:?}");
    }
}

/// The sentence "Not built yet: `name`" with the name at its place.
fn about(name: &str) -> Vec<Part> {
    english().sentence(marker::NOT_BUILT_LABEL, &Named, &[user(name)])
}

/// The count of `wanted` in `text`.
fn count(text: &str, wanted: char) -> usize {
    text.chars()
        .filter(|character| *character == wanted)
        .count()
}

/// A name with `control` at the start, in the middle and at the end.
fn name_with(control: char) -> String {
    format!("{control}Ada{control}Lovelace{control}")
}

/// Checks that `control` is dropped from a name in an element, in a value and
/// in a sentence of a message, and that the page puts exactly one isolate
/// around the name in a value.
#[track_caller]
fn assert_control_dropped(control: char) {
    let name = name_with(control);
    assert_eq!(plain_name(&name), "AdaLovelace", "{control:?}");
    assert_eq!(
        render(move || rsx! { Untrusted { text: user(&name) } }),
        "<bdi>AdaLovelace</bdi>",
        "{control:?}"
    );
    let name = name_with(control);
    let value = attr_text(&user(&name));
    assert_eq!(value, "\u{2068}AdaLovelace\u{2069}", "{control:?}");
    let value = attr_sentence(&about(&name));
    assert_eq!(
        value, "Not built yet: \u{2068}AdaLovelace\u{2069}",
        "{control:?}"
    );
    assert_eq!(count(value.as_str(), '\u{2068}'), 1, "{control:?}");
    assert_eq!(count(value.as_str(), '\u{2069}'), 1, "{control:?}");
    let html = render(move || {
        let parts = about(&name);
        rsx! { Sentence { parts } }
    });
    assert_eq!(html, "Not built yet: <bdi>AdaLovelace</bdi>", "{control:?}");
}

macro_rules! one_test_per_control {
    ($($test:ident = $control:expr;)*) => {
        $(
            #[test]
            fn $test() {
                assert!(is_direction_control($control));
                assert_control_dropped($control);
            }
        )*
    };
}

one_test_per_control! {
    a_left_to_right_embedding_in_a_name_is_dropped = '\u{202a}';
    a_right_to_left_embedding_in_a_name_is_dropped = '\u{202b}';
    a_pop_of_an_embedding_in_a_name_is_dropped = '\u{202c}';
    a_left_to_right_override_in_a_name_is_dropped = '\u{202d}';
    a_right_to_left_override_in_a_name_is_dropped = '\u{202e}';
    a_left_to_right_isolate_in_a_name_is_dropped = '\u{2066}';
    a_right_to_left_isolate_in_a_name_is_dropped = '\u{2067}';
    a_first_strong_isolate_in_a_name_is_dropped = '\u{2068}';
    a_pop_of_an_isolate_in_a_name_is_dropped = '\u{2069}';
    a_left_to_right_mark_in_a_name_is_dropped = '\u{200e}';
    a_right_to_left_mark_in_a_name_is_dropped = '\u{200f}';
    an_arabic_letter_mark_in_a_name_is_dropped = '\u{061c}';
}

#[test]
fn the_list_of_controls_of_the_tests_is_the_list_of_the_code() {
    // Every character the code treats as a control is tested above, and every
    // other character of the blocks around them is not a control.
    for code in 0x0000_u32..0x2100 {
        let Some(character) = char::from_u32(code) else {
            continue;
        };
        assert_eq!(
            is_direction_control(character),
            CONTROLS.contains(&character),
            "{character:?}"
        );
    }
}

#[test]
fn a_name_that_is_not_cleaned_would_fail_these_tests() {
    // The control of the tests: the same check on a name wrapped without
    // `plain_name` finds the control inside the isolate.
    for control in CONTROLS {
        let naive = format!("\u{2068}{}\u{2069}", name_with(control));
        let inner: String = naive
            .chars()
            .skip(1)
            .take(naive.chars().count() - 2)
            .collect();
        assert!(inner.chars().any(is_direction_control), "{control:?}");
    }
}

#[test]
fn a_line_or_paragraph_separator_in_a_name_is_a_space() {
    for separator in ['\u{2028}', '\u{2029}'] {
        let name = format!("Ada{separator}Lovelace");
        assert_eq!(plain_name(&name), "Ada Lovelace");
        assert_eq!(attr_text(&user(&name)), "\u{2068}Ada Lovelace\u{2069}");
        let html = render(move || rsx! { Untrusted { text: user(&name) } });
        assert_eq!(html, "<bdi>Ada Lovelace</bdi>");
    }
}

#[test]
fn the_joiners_that_belong_to_a_spelling_stay() {
    let name = "\u{0645}\u{200d}\u{0646}\u{200c}\u{0647}";
    assert_eq!(plain_name(name), name);
}

/// Names that look like something to a formatter: a place for a value, a string
/// literal, the characters that stand for the places of names, a line that
/// would start another message.
const TRICKY_NAMES: [&str; 5] = [
    "{ $count }",
    "{\"x\"}",
    "\u{fdd0}",
    "\u{fdd1}",
    "a\nkey = b",
];

#[test]
fn a_name_that_looks_like_message_syntax_is_shown_whole_in_one_isolate() {
    for tricky in TRICKY_NAMES {
        let html = render(move || {
            let parts = about(tricky);
            rsx! { Sentence { parts } }
        });
        assert_eq!(
            html,
            format!(
                "Not built yet: <bdi>{}</bdi>",
                crate::test_probes::escaped(tricky)
            ),
            "{tricky:?}"
        );
        assert_eq!(html.matches("<bdi>").count(), 1, "{tricky:?}");
        let value = attr_sentence(&about(tricky));
        assert_eq!(
            value.as_str(),
            format!("Not built yet: \u{2068}{tricky}\u{2069}"),
            "{tricky:?}"
        );
    }
}
