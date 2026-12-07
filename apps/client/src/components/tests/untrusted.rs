// SPDX-License-Identifier: AGPL-3.0-only
//! Untrusted text: isolated text nodes, and attribute values with no
//! direction control.

use dioxus::prelude::*;

use crate::components::untrusted::{MessageBody, Untrusted, attr_text, is_direction_control};
use crate::test_probes::render;

#[test]
fn a_name_is_an_isolated_text_node() {
    let html = render(|| rsx! { Untrusted { text: "Ada <b>" } });
    assert_eq!(html, "<bdi>Ada &#60;b&#62;</bdi>");
}

#[test]
fn a_message_is_one_paragraph_per_line_with_its_own_direction() {
    let html = render(|| rsx! { MessageBody { text: "one\nhttps://planted.example\n" } });
    assert_eq!(
        html,
        "<div class=\"message-body\"><p dir=\"auto\">one</p><p dir=\"auto\">https://planted.example</p><p dir=\"auto\"></p></div>"
    );
}

#[test]
fn an_attribute_value_holds_no_direction_control_and_sits_in_one_isolate() {
    let value = attr_text("a\u{202e}b\u{2066}c\u{2069}d\u{200f}e\u{061c}");
    assert_eq!(value, "\u{2068}abcde\u{2069}");
    let inner: String = value
        .chars()
        .skip(1)
        .take(value.chars().count() - 2)
        .collect();
    assert!(!inner.chars().any(is_direction_control), "{inner:?}");
}

#[test]
fn every_direction_control_is_known() {
    for control in [
        '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
        '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ] {
        assert!(is_direction_control(control), "{control:?}");
    }
    for plain in ['a', ' ', '#', '\u{05d0}'] {
        assert!(!is_direction_control(plain), "{plain:?}");
    }
}
