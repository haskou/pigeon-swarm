// SPDX-License-Identifier: AGPL-3.0-only
//! Untrusted text: isolated text nodes, and attribute values with no
//! direction control.

use dioxus::prelude::*;

use crate::components::untrusted::{MessageBody, Sentence, Untrusted, attr_sentence, attr_text};
use crate::test_probes::{DIRECTION_CONTROLS as CONTROLS, english, render, user};
use crate::text::Part;
use crate::text::arguments::Named;
use crate::text::common::marker;
use crate::text::names::{is_direction_control, plain_name};

#[test]
fn a_name_is_an_isolated_text_node() {
    let html = render(|| rsx! { Untrusted { text: user("Ada <b>") } });
    assert_eq!(html, "<bdi>Ada &#60;b&#62;</bdi>");
}

#[test]
fn a_message_is_one_paragraph_per_line_with_its_own_direction() {
    let html = render(|| rsx! { MessageBody { text: user("one\nhttps://planted.example\n") } });
    assert_eq!(
        html,
        "<div class=\"message-body\"><p dir=\"auto\">one</p><p dir=\"auto\">https://planted.example</p><p dir=\"auto\"></p></div>"
    );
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
